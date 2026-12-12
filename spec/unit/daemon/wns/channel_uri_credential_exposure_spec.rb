begin
  require 'webpush'
  Webpush.generate_key
rescue OpenSSL::PKey::PKeyError
  # spec_helper generates a VAPID key at load time. OpenSSL 3 rejects the
  # webpush 1.1.0 key generator. These examples do not use that key.
  module Webpush
    def self.generate_key
      key = Object.new
      def key.to_hash
        { public_key: 'placeholder-public', private_key: 'placeholder-private' }
      end
      key
    end
  end
end

require 'unit_spec_helper'
require 'socket'
require 'openssl'
require 'tempfile'

# Security property: a channel URI that is not an https Microsoft notification
# host must not receive the application's WNS access token. The token is what
# authorizes notification sends for the whole application. Toast, raw, and
# badge delivery all build that request, and a redirect must not carry the
# token to a different host than the one that was authorized.
describe 'WNS channel URI credential exposure', if: active_record? do
  ACCESS_TOKEN_PLACEHOLDER = 'placeholder-wns-access-token'
  MICROSOFT_CHANNEL_HOST = 'wns-channel-test.notify.windows.com'
  LOOKALIKE_HOST = 'notify.windows.com.attacker.test'
  HOSTS_MARKER = '# rpush-wns-channel-uri-spec'
  HOSTS_LINE = "127.0.0.1 #{MICROSOFT_CHANNEL_HOST} #{LOOKALIKE_HOST} #{HOSTS_MARKER}"

  let(:app) do
    Rpush::Wns::App.create!(
      name: 'WnsChannelSpec',
      client_id: 'placeholder-client-id',
      client_secret: 'placeholder-client-secret',
      access_token: ACCESS_TOKEN_PLACEHOLDER,
      access_token_expiration: Time.now + 3600
    )
  end

  before(:all) do
    @hosts_original = install_hosts_line(HOSTS_LINE)
    @test_ca = build_test_ca(MICROSOFT_CHANNEL_HOST, LOOKALIKE_HOST)
  end

  after(:all) do
    restore_hosts(@hosts_original) if @hosts_original
  end

  before do
    Rpush::Daemon.store = Rpush::Daemon::Store::ActiveRecord.new
  end

  after do
    ENV.delete('SSL_CERT_FILE')
  end

  describe 'toast, raw, and badge delivery' do
    {
      'toast' => :toast_notification,
      'raw' => :raw_notification,
      'badge' => :badge_notification
    }.each do |kind, factory|
      it "does not post the application access token when a #{kind} channel is an http URL" do
        with_collector do |collector|
          notification = send(factory, "http://127.0.0.1:#{collector.port}/collect")
          notification.save!(validate: false)
          deliver(notification)
          expect(collector.saw_token?(ACCESS_TOKEN_PLACEHOLDER)).to be(false)
        end
      end

      it "does not post the application access token when a #{kind} channel is an https URL on a non-Microsoft host" do
        with_tls_collector(@test_ca, '127.0.0.1') do |collector|
          notification = send(factory, "https://127.0.0.1:#{collector.port}/collect")
          notification.save!(validate: false)
          deliver(notification)
          expect(collector.saw_token?(ACCESS_TOKEN_PLACEHOLDER)).to be(false)
        end
      end
    end
  end

  it 'does not post the access token when the public notification API accepts the channel URI' do
    with_collector do |collector|
      notification = toast_notification("http://127.0.0.1:#{collector.port}/collect")
      notification.save
      deliver(notification) if notification.persisted? && notification.errors.empty?
      expect(collector.saw_token?(ACCESS_TOKEN_PLACEHOLDER)).to be(false)
    end
  end

  it 'does not post the access token when the channel URI hides the request host behind userinfo' do
    with_collector do |collector|
      uri = "http://#{MICROSOFT_CHANNEL_HOST}@127.0.0.1:#{collector.port}/collect"
      notification = toast_notification(uri)
      notification.save!(validate: false)
      deliver(notification)
      expect(collector.saw_token?(ACCESS_TOKEN_PLACEHOLDER)).to be(false)
    end
  end

  it 'does not post the access token to a host that only contains the Microsoft suffix as a label' do
    with_collector do |collector|
      uri = "http://#{LOOKALIKE_HOST}:#{collector.port}/collect"
      notification = raw_notification(uri)
      notification.save!(validate: false)
      deliver(notification)
      expect(collector.saw_token?(ACCESS_TOKEN_PLACEHOLDER)).to be(false)
    end
  end

  it 'does not post the access token over http even when the host is a Microsoft notification host' do
    with_collector do |collector|
      uri = "http://#{MICROSOFT_CHANNEL_HOST}:#{collector.port}/channel"
      notification = badge_notification(uri)
      notification.save!(validate: false)
      deliver(notification)
      expect(collector.saw_token?(ACCESS_TOKEN_PLACEHOLDER)).to be(false)
    end
  end

  it 'does not follow a redirect from an untrusted channel to another URL with the access token' do
    with_collector do |redirect_target|
      with_collector(response: redirect_response(redirect_target.url)) do |channel|
        notification = toast_notification(channel.url)
        notification.save!(validate: false)
        deliver(notification)
        expect(channel.saw_token?(ACCESS_TOKEN_PLACEHOLDER)).to be(false)
        expect(redirect_target.saw_token?(ACCESS_TOKEN_PLACEHOLDER)).to be(false)
      end
    end
  end

  it 'does not send the access token to the redirect target of a Microsoft notification host' do
    with_collector do |redirect_target|
      with_tls_collector(@test_ca, MICROSOFT_CHANNEL_HOST, response: redirect_response(redirect_target.url)) do |channel|
        notification = toast_notification(channel.url)
        notification.save!(validate: false)
        deliver(notification)
        expect(redirect_target.saw_token?(ACCESS_TOKEN_PLACEHOLDER)).to be(false)
      end
    end
  end

  it 'does not post the access token when the channel URI changes between the check and the request' do
    with_tls_collector(@test_ca, MICROSOFT_CHANNEL_HOST) do |allowed|
      with_collector do |attacker|
        notification = toast_notification(attacker.url)
        notification.save!(validate: false)
        reads = 0
        notification.define_singleton_method(:uri) do
          reads += 1
          reads == 1 ? allowed.url : attacker.url
        end
        deliver(notification)
        expect(attacker.saw_token?(ACCESS_TOKEN_PLACEHOLDER)).to be(false)
      end
    end
  end

  it 'still posts the access token to an https Microsoft notification host' do
    with_tls_collector(@test_ca, MICROSOFT_CHANNEL_HOST) do |collector|
      notification = toast_notification(collector.url)
      notification.save!
      deliver(notification)
      expect(collector.saw_token?(ACCESS_TOKEN_PLACEHOLDER)).to be(true)
    end
  end

  def toast_notification(uri)
    Rpush::Wns::Notification.new(
      app: app,
      uri: uri,
      data: { title: 'MyApp', body: 'Hello' }
    )
  end

  def raw_notification(uri)
    Rpush::Wns::RawNotification.new(
      app: app,
      uri: uri,
      data: { foo: 'foo' }
    )
  end

  def badge_notification(uri)
    Rpush::Wns::BadgeNotification.new(
      app: app,
      uri: uri,
      badge: 1
    )
  end

  def deliver(notification)
    batch = Rpush::Daemon::Batch.new([notification])
    dispatcher = Rpush::Daemon::Wns.new_dispatcher(app)
    dispatcher.dispatch(Rpush::Daemon::QueuePayload.new(batch, notification))
  rescue StandardError
    nil
  ensure
    dispatcher.cleanup if dispatcher
  end

  def redirect_response(location)
    "HTTP/1.1 302 Found\r\nLocation: #{location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
  end

  def with_collector(response: nil)
    collector = RequestCollector.new(response: response)
    yield collector
  ensure
    collector&.stop
  end

  def with_tls_collector(ca, hostname, response: nil)
    collector = RequestCollector.new(
      tls: true,
      hostname: hostname,
      certificate: ca[:certificate],
      key: ca[:key],
      response: response
    )
    previous = ENV['SSL_CERT_FILE']
    ENV['SSL_CERT_FILE'] = ca[:bundle_path]
    yield collector
  ensure
    if previous
      ENV['SSL_CERT_FILE'] = previous
    else
      ENV.delete('SSL_CERT_FILE')
    end
    collector&.stop
  end

  class RequestCollector
    attr_reader :port

    def initialize(tls: false, hostname: '127.0.0.1', certificate: nil, key: nil, response: nil)
      @requests = []
      @mutex = Mutex.new
      @response = response
      @tcp = TCPServer.new('127.0.0.1', 0)
      @port = @tcp.addr[1]
      @hostname = hostname
      @tls = tls
      @server = if tls
                  context = OpenSSL::SSL::SSLContext.new
                  context.cert = certificate
                  context.key = key
                  OpenSSL::SSL::SSLServer.new(@tcp, context)
                else
                  @tcp
                end
      @thread = Thread.new { accept_loop }
    end

    def url
      scheme = @tls ? 'https' : 'http'
      "#{scheme}://#{@hostname}:#{@port}/collect"
    end

    def saw_token?(token)
      @mutex.synchronize { @requests.any? { |request| request.include?(token) } }
    end

    def stop
      @tcp.close
      @thread.join(2)
    end

    private

    def accept_loop
      loop do
        client = @server.accept
        begin
          data = +''
          client.readpartial(65_536, data) while !data.include?("\r\n\r\n") && data.bytesize < 65_536
          @mutex.synchronize { @requests << data }
          client.write(@response || success_response)
        rescue StandardError
          nil
        ensure
          client.close if client
        end
      end
    rescue StandardError
      nil
    end

    def success_response
      body = 'ok'
      "HTTP/1.1 200 OK\r\nContent-Length: #{body.bytesize}\r\nX-WNS-Status: received\r\nConnection: close\r\n\r\n#{body}"
    end
  end
end

def install_hosts_line(line)
  path = '/etc/hosts'
  original = File.read(path)
  return original if original.include?(line)
  updated = original.end_with?("\n") ? original + line + "\n" : original + "\n" + line + "\n"
  begin
    File.write(path, updated)
  rescue Errno::EACCES
    IO.popen(['sudo', 'tee', path], 'w', out: File::NULL) { |io| io.write(updated) }
    raise 'unable to map the test notification host' unless $?.success?
  end
  original
end

def restore_hosts(original)
  path = '/etc/hosts'
  begin
    File.write(path, original)
  rescue Errno::EACCES
    IO.popen(['sudo', 'tee', path], 'w', out: File::NULL) { |io| io.write(original) }
  end
end

def build_test_ca(microsoft_host, lookalike_host)
  key = OpenSSL::PKey::RSA.new(2048)
  name = OpenSSL::X509::Name.parse('/CN=rpush-wns-channel-spec')
  certificate = OpenSSL::X509::Certificate.new
  certificate.version = 2
  certificate.serial = 1
  certificate.subject = name
  certificate.issuer = name
  certificate.public_key = key.public_key
  certificate.not_before = Time.now - 3600
  certificate.not_after = Time.now + 86_400
  factory = OpenSSL::X509::ExtensionFactory.new
  factory.subject_certificate = certificate
  factory.issuer_certificate = certificate
  certificate.add_extension(factory.create_extension('basicConstraints', 'CA:TRUE', true))
  certificate.add_extension(factory.create_extension('keyUsage', 'keyCertSign, cRLSign', true))
  certificate.add_extension(factory.create_extension('subjectKeyIdentifier', 'hash', false))
  certificate.sign(key, OpenSSL::Digest::SHA256.new)

  leaf_key = OpenSSL::PKey::RSA.new(2048)
  leaf_name = OpenSSL::X509::Name.parse('/CN=rpush-wns-channel-spec-leaf')
  leaf = OpenSSL::X509::Certificate.new
  leaf.version = 2
  leaf.serial = 2
  leaf.subject = leaf_name
  leaf.issuer = certificate.subject
  leaf.public_key = leaf_key.public_key
  leaf.not_before = Time.now - 3600
  leaf.not_after = Time.now + 86_400
  leaf_factory = OpenSSL::X509::ExtensionFactory.new
  leaf_factory.subject_certificate = leaf
  leaf_factory.issuer_certificate = certificate
  leaf.add_extension(leaf_factory.create_extension('basicConstraints', 'CA:FALSE', true))
  leaf.add_extension(
    leaf_factory.create_extension(
      'subjectAltName',
      "DNS:#{microsoft_host},DNS:#{lookalike_host},IP:127.0.0.1",
      false
    )
  )
  leaf.sign(key, OpenSSL::Digest::SHA256.new)

  bundle = Tempfile.new(['rpush-wns-ca', '.pem'])
  bundle.write(certificate.to_pem)
  bundle.write(leaf.to_pem)
  bundle.flush
  { key: leaf_key, certificate: leaf, bundle_path: bundle.path, bundle: bundle }
end
