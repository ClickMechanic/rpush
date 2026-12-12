require 'unit_spec_helper'
require 'tempfile'

# Stand-in for the daemon HTTP client. Returns only the status, body, and
# headers delivery reads. Delivery itself parses the token response, stores
# it, and logs.
class AccessTokenRefreshHttp
  Response = Struct.new(:code, :body, :header, :to_hash)

  attr_reader :requests

  def initialize(routes)
    @routes = routes
    @requests = []
  end

  def request(uri, post)
    @requests << [uri, post]
    route = @routes.find { |candidate| candidate[:match].call(uri) }
    raise "unexpected request #{uri}" unless route

    route[:response].call
  end
end

# Security spec: a bearer token obtained during Amazon (ADM) or Windows (WNS)
# token refresh must not be recoverable from the log, including by another
# account that can read a log file created under a typical umask.
describe 'push access token logging' do
  # Obvious placeholders. These stand in for values the token endpoint returns
  # and for the app credentials the daemon already holds.
  let(:adm_placeholder) { 'placeholder-adm-bearer' }
  let(:wns_placeholder) { 'placeholder-wns-bearer' }
  let(:log_dir) { Dir.mktmpdir('rpush-access-token-log') }
  let(:log_path) { File.join(log_dir, 'rpush.log') }
  let(:batch) { double('batch').as_null_object }

  def use_real_logger(level)
    Rpush.logger = nil
    Rpush.config.logger = nil
    Rpush.config.log_file = log_path
    Rpush.config.log_level = level
    Rpush.config.foreground = true
    Rpush.config.foreground_logging = true
  end

  def log_contents
    File.exist?(log_path) ? File.read(log_path) : ''
  end

  def authorization_header(post)
    post['Authorization'] || post['authorization']
  end

  def token_response(placeholder)
    AccessTokenRefreshHttp::Response.new(
      200,
      JSON.dump('access_token' => placeholder, 'expires_in' => 3600),
      {},
      {}
    )
  end

  def adm_message_response(code: 200, body: nil)
    AccessTokenRefreshHttp::Response.new(
      code,
      body || JSON.dump('registrationID' => 'device-reg'),
      {},
      {}
    )
  end

  def wns_message_response
    AccessTokenRefreshHttp::Response.new(
      200,
      '',
      {},
      { 'X-WNS-Status' => ['received'] }
    )
  end

  # Logger writes foreground lines to the STDOUT constant.
  def capture_stdout
    captured = Tempfile.new('rpush-stdout')
    original = STDOUT.dup
    STDOUT.reopen(captured)
    STDOUT.sync = true
    yield
    STDOUT.flush
    captured.rewind
    captured.read
  ensure
    STDOUT.reopen(original)
    original.close
    captured.close!
  end

  def install_store
    Rpush::Daemon.store = Rpush::Daemon::Store::ActiveRecord.new
  end

  def deliver_adm(app, notification, http)
    install_store
    delivery = Rpush::Daemon::Adm::Delivery.new(app, http, notification, batch)
    stdout = capture_stdout { delivery.perform }
    [http, stdout]
  end

  def deliver_wns(app, notification, http)
    install_store
    delivery = Rpush::Daemon::Wns::Delivery.new(app, http, notification, batch)
    stdout = capture_stdout { delivery.perform }
    [http, stdout]
  end

  def expect_token_stays_out_of_logs(placeholder, stdout, http, token_uri)
    token_posts = http.requests.select { |uri, _post| uri == token_uri }
    expect(token_posts).not_to be_empty

    message_posts = http.requests.reject { |uri, _post| uri == token_uri }
    expect(message_posts.map { |_uri, post| authorization_header(post) }.compact.join).to include(placeholder)

    readable_log = [log_contents, stdout].join("\n")
    expect(readable_log).not_to include(placeholder)
  end

  around do |example|
    previous_umask = File.umask(0o022)
    example.run
  ensure
    File.umask(previous_umask) if previous_umask
    FileUtils.remove_entry(log_dir) if log_dir && File.directory?(log_dir)
  end

  describe 'Amazon Device Messaging delivery' do
    let(:app) do
      Rpush::Adm::App.create!(
        name: 'MyApp',
        client_id: 'placeholder-adm-client',
        client_secret: 'placeholder-adm-secret'
      )
    end
    let(:notification) do
      Rpush::Adm::Notification.create!(
        app: app,
        registration_ids: ['device-reg'],
        deliver_after: Time.now,
        data: { 'message' => 'hello' }
      )
    end

    def http_for_refresh
      AccessTokenRefreshHttp.new([
        {
          match: ->(uri) { uri == Rpush::Daemon::Adm::Delivery::AMAZON_TOKEN_URI },
          response: -> { token_response(adm_placeholder) }
        },
        {
          match: ->(_uri) { true },
          response: -> { adm_message_response }
        }
      ])
    end

    shared_examples 'a refresh that keeps the bearer token out of logs' do |level|
      it "does not write the bearer token to the log at severity #{level}" do
        use_real_logger(level)
        http, stdout = deliver_adm(app, notification, http_for_refresh)
        expect_token_stays_out_of_logs(adm_placeholder, stdout, http, Rpush::Daemon::Adm::Delivery::AMAZON_TOKEN_URI)
      end
    end

    context 'when the stored token is missing' do
      before { app.update!(access_token: nil, access_token_expiration: nil) }

      include_examples 'a refresh that keeps the bearer token out of logs', Logger::INFO
    end

    context 'when the stored token is expired' do
      before { app.update!(access_token: 'placeholder-adm-expired', access_token_expiration: Time.now - 60) }

      include_examples 'a refresh that keeps the bearer token out of logs', Logger::INFO
    end

    context 'when Amazon rejects the current token' do
      let(:refreshed_placeholder) { 'placeholder-adm-refreshed-bearer' }

      before do
        app.update!(access_token: 'placeholder-adm-rejected', access_token_expiration: Time.now + 3600)
      end

      it 'does not write the replacement bearer token to the log' do
        use_real_logger(Logger::INFO)
        calls = { message: 0 }
        http = AccessTokenRefreshHttp.new([
          {
            match: ->(uri) { uri == Rpush::Daemon::Adm::Delivery::AMAZON_TOKEN_URI },
            response: -> { token_response(refreshed_placeholder) }
          },
          {
            match: ->(_uri) { true },
            response: lambda {
              calls[:message] += 1
              if calls[:message] == 1
                adm_message_response(code: 401, body: '')
              else
                adm_message_response
              end
            }
          }
        ])

        _http, stdout = deliver_adm(app, notification, http)
        expect(app.reload.access_token).to eq(refreshed_placeholder)
        readable_log = [log_contents, stdout].join("\n")
        expect(readable_log).not_to include(refreshed_placeholder)
      end
    end
  end

  describe 'Windows Notification Service delivery' do
    let(:app) do
      Rpush::Wns::App.create!(
        name: 'MyApp',
        client_id: 'placeholder-wns-client',
        client_secret: 'placeholder-wns-secret'
      )
    end
    let(:notification) do
      Rpush::Wns::Notification.create!(
        app: app,
        uri: 'https://example.test/channel',
        deliver_after: Time.now,
        data: { 'title' => 'Hello', 'body' => 'World' }
      )
    end

    def http_for_refresh
      AccessTokenRefreshHttp.new([
        {
          match: ->(uri) { uri == Rpush::Daemon::Wns::Delivery::WPN_TOKEN_URI },
          response: -> { token_response(wns_placeholder) }
        },
        {
          match: ->(_uri) { true },
          response: -> { wns_message_response }
        }
      ])
    end

    shared_examples 'a refresh that keeps the bearer token out of logs' do |level|
      it "does not write the bearer token to the log at severity #{level}" do
        use_real_logger(level)
        http, stdout = deliver_wns(app, notification, http_for_refresh)
        expect_token_stays_out_of_logs(wns_placeholder, stdout, http, Rpush::Daemon::Wns::Delivery::WPN_TOKEN_URI)
      end
    end

    context 'when the stored token is missing' do
      before { app.update!(access_token: nil, access_token_expiration: nil) }

      include_examples 'a refresh that keeps the bearer token out of logs', Logger::INFO
    end

    context 'when the stored token is expired' do
      before { app.update!(access_token: 'placeholder-wns-expired', access_token_expiration: Time.now - 60) }

      include_examples 'a refresh that keeps the bearer token out of logs', Logger::INFO
    end
  end

  describe 'default log file permissions' do
    it 'does not leave the log readable by group or other accounts when created under umask 022' do
      use_real_logger(Logger::INFO)
      Rpush.logger.info('daemon started')

      mode = File.stat(log_path).mode
      expect(mode & 0o077).to eq(0)
    end
  end
end
