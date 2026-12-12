require 'unit_spec_helper'

# Security spec for bearer tokens obtained during Windows and ADM delivery.
# These examples fail while a refreshed access token is written to the log,
# or while the log file is created so other accounts can read it.
WNS_BEARER_PLACEHOLDER = 'placeholder-wns-bearer'.freeze
ADM_BEARER_PLACEHOLDER = 'placeholder-adm-bearer'.freeze

class AccessTokenDisclosureResponse
  attr_reader :code, :body

  def initialize(code, body, headers = {})
    @code = code
    @body = body
    @headers = headers
  end

  def to_hash
    @headers
  end
end

describe 'access token disclosure' do
  def open_product_log(level)
    directory = Dir.mktmpdir('rpush-log')
    path = File.join(directory, 'rpush.log')
    Rpush.config.logger = nil
    Rpush.config.log_file = path
    Rpush.config.log_level = level
    Rpush.config.foreground = false
    Rpush.config.foreground_logging = true
    Rpush.logger = nil
    previous_umask = File.umask(0o022)
    begin
      Rpush.logger = Rpush::Logger.new
    ensure
      File.umask(previous_umask)
    end
    [directory, path]
  end

  def log_text(path, stdout)
    parts = []
    parts << File.read(path) if File.exist?(path)
    parts << stdout.string if stdout
    parts.join("\n")
  end

  def attach_store
    Rpush::Daemon.store = Rpush::Daemon::Store::ActiveRecord.new
  end

  def wns_notification(access_token:, expiration:)
    app = Rpush::Wns::App.create!(
      name: 'MyApp',
      client_id: 'placeholder-wns-client',
      client_secret: 'placeholder-wns-secret',
      access_token: access_token,
      access_token_expiration: expiration
    )
    notification = Rpush::Wns::Notification.create!(
      app: app,
      data: { title: 'Title', body: 'Body', param: '/item' },
      uri: 'https://notify.example/channel',
      deliver_after: Time.now
    )
    [app, notification]
  end

  def adm_notification(access_token:, expiration:)
    app = Rpush::Adm::App.create!(
      name: 'MyApp',
      client_id: 'placeholder-adm-client',
      client_secret: 'placeholder-adm-secret',
      access_token: access_token,
      access_token_expiration: expiration
    )
    notification = Rpush::Adm::Notification.create!(
      app: app,
      registration_ids: ['device-1'],
      deliver_after: Time.now,
      data: { 'message' => 'hello' }
    )
    [app, notification]
  end

  def token_http(token_uri, bearer, delivery_response)
    token_body = JSON.dump(access_token: bearer, expires_in: 3600)
    token_response = AccessTokenDisclosureResponse.new(200, token_body)
    sent_authorization = nil
    http = Object.new
    http.define_singleton_method(:request) do |uri, request|
      if uri == token_uri
        token_response
      else
        sent_authorization = request['Authorization']
        delivery_response
      end
    end
    [http, -> { sent_authorization }]
  end

  def deliver(delivery_class, app, http, notification)
    batch = double(
      mark_failed: nil,
      mark_delivered: nil,
      mark_retryable: nil,
      notification_processed: nil,
      mark_all_retryable: nil,
      mark_all_delivered: nil
    )
    delivery_class.new(app, http, notification, batch).perform
  end

  def refute_bearer_in_log(path, stdout, bearer)
    written = log_text(path, stdout)
    expect(written).not_to include(bearer)
  end

  describe 'Windows push delivery' do
    let(:delivery_headers) { { 'X-WNS-Status' => ['received'] } }
    let(:delivery_response) { AccessTokenDisclosureResponse.new(200, '', delivery_headers) }

    after do
      FileUtils.remove_entry(@log_directory) if @log_directory
    end

    def run_wns(access_token:, expiration:, level: Logger::INFO)
      app, notification = wns_notification(access_token: access_token, expiration: expiration)
      @log_directory, path = open_product_log(level)
      attach_store
      http, authorization = token_http(
        Rpush::Daemon::Wns::Delivery::WPN_TOKEN_URI,
        WNS_BEARER_PLACEHOLDER,
        delivery_response
      )
      stdout = StringIO.new
      Rpush.config.foreground = true
      stub_const('STDOUT', stdout)
      deliver(Rpush::Daemon::Wns::Delivery, app, http, notification)
      [app, path, stdout, authorization.call]
    end

    it 'refreshes a missing token and does not write that bearer to the log' do
      app, path, stdout, authorization = run_wns(access_token: nil, expiration: nil)

      expect(app.access_token).to eq(WNS_BEARER_PLACEHOLDER)
      expect(authorization).to eq("Bearer #{WNS_BEARER_PLACEHOLDER}")
      refute_bearer_in_log(path, stdout, WNS_BEARER_PLACEHOLDER)
    end

    it 'refreshes an expired token and does not write the new bearer to the log' do
      app, path, stdout, authorization = run_wns(
        access_token: 'placeholder-previous-wns-bearer',
        expiration: Time.now - 60
      )

      expect(app.access_token).to eq(WNS_BEARER_PLACEHOLDER)
      expect(authorization).to eq("Bearer #{WNS_BEARER_PLACEHOLDER}")
      refute_bearer_in_log(path, stdout, WNS_BEARER_PLACEHOLDER)
    end

    it 'does not write the refreshed bearer when the logger accepts debug records' do
      _app, path, stdout, _authorization = run_wns(
        access_token: nil,
        expiration: nil,
        level: Logger::DEBUG
      )

      refute_bearer_in_log(path, stdout, WNS_BEARER_PLACEHOLDER)
    end
  end

  describe 'ADM delivery' do
    let(:delivery_response) do
      AccessTokenDisclosureResponse.new(200, JSON.dump('registrationID' => 'device-1'))
    end

    after do
      FileUtils.remove_entry(@log_directory) if @log_directory
    end

    def run_adm(access_token:, expiration:, level: Logger::INFO)
      app, notification = adm_notification(access_token: access_token, expiration: expiration)
      @log_directory, path = open_product_log(level)
      attach_store
      http, authorization = token_http(
        Rpush::Daemon::Adm::Delivery::AMAZON_TOKEN_URI,
        ADM_BEARER_PLACEHOLDER,
        delivery_response
      )
      stdout = StringIO.new
      Rpush.config.foreground = true
      stub_const('STDOUT', stdout)
      deliver(Rpush::Daemon::Adm::Delivery, app, http, notification)
      [app, path, stdout, authorization.call]
    end

    it 'refreshes a missing token and does not write that bearer to the log' do
      app, path, stdout, authorization = run_adm(access_token: nil, expiration: nil)

      expect(app.access_token).to eq(ADM_BEARER_PLACEHOLDER)
      expect(authorization).to eq("Bearer #{ADM_BEARER_PLACEHOLDER}")
      refute_bearer_in_log(path, stdout, ADM_BEARER_PLACEHOLDER)
    end

    it 'refreshes an expired token and does not write the new bearer to the log' do
      app, path, stdout, authorization = run_adm(
        access_token: 'placeholder-previous-adm-bearer',
        expiration: Time.now - 60
      )

      expect(app.access_token).to eq(ADM_BEARER_PLACEHOLDER)
      expect(authorization).to eq("Bearer #{ADM_BEARER_PLACEHOLDER}")
      refute_bearer_in_log(path, stdout, ADM_BEARER_PLACEHOLDER)
    end

    it 'does not write the refreshed bearer when the logger accepts debug records' do
      _app, path, stdout, _authorization = run_adm(
        access_token: nil,
        expiration: nil,
        level: Logger::DEBUG
      )

      refute_bearer_in_log(path, stdout, ADM_BEARER_PLACEHOLDER)
    end
  end

  describe 'log file created by the daemon logger' do
    after do
      FileUtils.remove_entry(@log_directory) if @log_directory
    end

    it 'is not readable by accounts other than the owner under a typical umask' do
      @log_directory, path = open_product_log(Logger::INFO)

      expect(File.exist?(path)).to be(true)
      mode = File.stat(path).mode & 0o777
      expect(mode & 0o077).to eq(0)
    end
  end
end
