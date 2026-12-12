# These examples fail while certificate-based and token-based Apple push, and the
# legacy binary connection, accept a peer that is not Apple.
#
# Run:
#   bundle exec rspec spec/security/apple_push_tls_peer_verification_spec.rb

require 'English'
require 'fileutils'
require 'json'
require 'logger'
require 'open3'
require 'socket'
require 'tmpdir'

CERT_DIR = Dir.mktmpdir('rpush-apple-push-tls')

def openssl_run(*args)
  output, status = Open3.capture2e('openssl', *args)
  raise "openssl #{args.join(' ')} failed: #{output}" unless status.success?
end

openssl_run('req', '-x509', '-newkey', 'rsa:2048', '-keyout', File.join(CERT_DIR, 'ca.key'),
            '-out', File.join(CERT_DIR, 'ca.crt'), '-days', '2', '-nodes', '-subj', '/CN=RpushProbeCA')

APPLE_NAMES = %w[
  api.push.apple.com
  api.sandbox.push.apple.com
  gateway.push.apple.com
  gateway.sandbox.push.apple.com
  feedback.push.apple.com
  feedback.sandbox.push.apple.com
].freeze

def issue_certificate(name, sans, signer: nil)
  key_path = File.join(CERT_DIR, "#{name}.key")
  csr_path = File.join(CERT_DIR, "#{name}.csr")
  crt_path = File.join(CERT_DIR, "#{name}.crt")
  openssl_run('req', '-newkey', 'rsa:2048', '-keyout', key_path, '-out', csr_path, '-nodes',
              '-subj', "/CN=#{sans.first}", '-addext', "subjectAltName=#{sans.map { |san| "DNS:#{san}" }.join(',')}")
  if signer
    openssl_run('x509', '-req', '-in', csr_path, '-CA', signer[:crt], '-CAkey', signer[:key],
                '-CAcreateserial', '-out', crt_path, '-days', '2', '-copy_extensions', 'copy')
  else
    openssl_run('x509', '-req', '-in', csr_path, '-signkey', key_path, '-out', crt_path,
                '-days', '2', '-copy_extensions', 'copy')
  end
  [crt_path, key_path]
end

issue_certificate('untrusted-apple', APPLE_NAMES)
issue_certificate('wrong-name', ['not-apple.example'],
                  signer: { crt: File.join(CERT_DIR, 'ca.crt'), key: File.join(CERT_DIR, 'ca.key') })
issue_certificate('client', ['rpush-client'])

trusted_bundle = File.read('/etc/ssl/certs/ca-certificates.crt')
trusted_bundle << "\n" unless trusted_bundle.end_with?("\n")
trusted_bundle << File.read(File.join(CERT_DIR, 'ca.crt'))
TRUSTED_BUNDLE_PATH = File.join(CERT_DIR, 'trusted-bundle.pem')
File.write(TRUSTED_BUNDLE_PATH, trusted_bundle)

# OpenSSL reads SSL_CERT_FILE when the default trust store is created.
ENV['SSL_CERT_FILE'] = TRUSTED_BUNDLE_PATH unless defined?(OpenSSL)

require 'openssl'
require 'active_support/isolated_execution_state'
require 'active_support/core_ext/object/blank'
require 'active_support/core_ext/integer/time'
require 'net-http2'
require 'jwt'

ca_certificate = OpenSSL::X509::Certificate.new(File.read(File.join(CERT_DIR, 'ca.crt')))
begin
  OpenSSL::SSL::SSLContext::DEFAULT_CERT_STORE.add_cert(ca_certificate)
rescue OpenSSL::X509::StoreError
  nil
end

$LOAD_PATH.unshift(File.expand_path('../../lib', __dir__))

module Rpush
  class << self
    def logger
      @logger ||= Logger.new(File::NULL)
    end

    def reflection_stack
      @reflection_stack ||= []
    end
  end

  module Daemon
    class << self
      attr_accessor :store
    end
  end
end

require 'rpush/reflectable'
require 'rpush/daemon/loggable'
require 'rpush/daemon/delivery'
require 'rpush/daemon/interruptible_sleep'
require 'rpush/daemon/tcp_connection'
require 'rpush/daemon/ring_buffer'
require 'rpush/daemon/apns/delivery'
require 'rpush/daemon/apns/feedback_receiver'
require 'rpush/daemon/apns2/delivery'
require 'rpush/daemon/dispatcher/apns_http2'
require 'rpush/daemon/apnsp8/token'
require 'rpush/daemon/apnsp8/delivery'
require 'rpush/daemon/dispatcher/apnsp8_http2'
require 'rpush/daemon/dispatcher/http'
require 'rpush/daemon/dispatcher/tcp'
require 'rpush/daemon/dispatcher/apns_tcp'
require 'rpush/daemon/service_config_methods'
require 'rpush/daemon/apns'

module ApplePeerRedirect
  HOSTS = APPLE_NAMES
  PORTS = [443, 2195, 2196].freeze

  class << self
    attr_accessor :port

    def host?(value)
      HOSTS.include?(value.to_s)
    end
  end
end

module AppleGetaddrinfoRedirect
  def getaddrinfo(nodename, *args)
    if ApplePeerRedirect.host?(nodename)
      return [[
        'AF_INET', 0, nodename, '127.0.0.1',
        Socket::AF_INET, Socket::SOCK_STREAM, Socket::IPPROTO_TCP
      ]]
    end
    super
  end

  def pack_sockaddr_in(port, host)
    if host == '127.0.0.1' && ApplePeerRedirect.port && ApplePeerRedirect::PORTS.include?(port.to_i)
      port = ApplePeerRedirect.port
    end
    super
  end
end

class << Socket
  prepend AppleGetaddrinfoRedirect
end

module AppleTCPSocketRedirect
  def initialize(remote_host, remote_port, local_host = nil, local_port = nil)
    if ApplePeerRedirect.host?(remote_host) && ApplePeerRedirect.port
      super('127.0.0.1', ApplePeerRedirect.port, local_host, local_port)
    else
      super(remote_host, remote_port, local_host, local_port)
    end
  end
end

TCPSocket.prepend(AppleTCPSocketRedirect)

class RogueApplePeer
  attr_reader :raw, :paths, :bodies, :feedback_bytes, :error

  def initialize(certificate_path, key_path, protocol:, reply: nil)
    @certificate = OpenSSL::X509::Certificate.new(File.read(certificate_path))
    @key = OpenSSL::PKey::RSA.new(File.read(key_path))
    @protocol = protocol
    @reply = reply
    @raw = +''
    @paths = []
    @bodies = []
    @feedback_bytes = +''
    @done = false
    @error = nil
  end

  def start
    @tcp = TCPServer.new('127.0.0.1', 0)
    ApplePeerRedirect.port = @tcp.local_address.ip_port
    @thread = Thread.new { accept_one }
    self
  end

  def done?
    @done
  end

  def stop
    @tcp.close if @tcp && !@tcp.closed?
    @ssl.close if @ssl
    @thread.join(2) if @thread
  rescue IOError
    nil
  end

  private

  def accept_one
    client = accept_tcp
    return unless client

    context = OpenSSL::SSL::SSLContext.new
    context.cert = @certificate
    context.key = @key
    context.min_version = OpenSSL::SSL::TLS1_2_VERSION
    context.alpn_protocols = ['h2'] if @protocol == :http2
    @ssl = OpenSSL::SSL::SSLSocket.new(client, context)
    @ssl.sync_close = true
    @ssl.accept
    @ssl.write(@reply) if @reply

    if @protocol == :http2
      read_http2
    else
      read_bytes
    end
  rescue StandardError => e
    @error = e
  ensure
    @done = true
    @ssl.close if @ssl && !@ssl.closed?
  end

  def accept_tcp
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 5
    loop do
      remaining = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
      return nil if remaining <= 0

      ready, = IO.select([@tcp], nil, nil, remaining)
      return @tcp.accept if ready
    end
  end

  def read_http2
    connection = HTTP2::Server.new
    connection.on(:frame) { |bytes| @ssl.write(bytes) }
    connection.on(:stream) do |stream|
      stream.on(:headers) do |headers|
        parsed = headers.each_slice(2).to_h
        @paths << parsed[':path'].to_s
      end
      stream.on(:data) { |chunk| @bodies << chunk.dup }
      stream.on(:half_close) do
        stream.headers({ ':status' => '200', 'content-length' => '0' }, end_stream: true)
      end
    end

    read_until_idle do |chunk|
      @raw << chunk
      connection << chunk
    end
  end

  def read_bytes
    read_until_idle { |chunk| @raw << chunk }
    @feedback_bytes = @raw.dup
  end

  def read_until_idle
    idle_deadline = nil
    loop do
      wait = idle_deadline ? [idle_deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC), 0].max : 2
      break if wait <= 0

      ready, = IO.select([@ssl], nil, nil, wait)
      unless ready
        break if idle_deadline
        next
      end

      begin
        chunk = @ssl.read_nonblock(16 * 1024)
      rescue IO::WaitReadable
        next
      rescue EOFError
        break
      end
      yield chunk
      idle_deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 0.3
    end
  end
end

class RecordingBatch
  def initialize(notification)
    @notification = notification
    @delivered = []
    @failed = []
  end

  def each_notification
    yield @notification
  end

  def mark_delivered(notification)
    @delivered << notification
  end

  def mark_all_delivered
    @delivered << @notification
  end

  def mark_failed(*args)
    @failed << args
  end

  def mark_all_failed(*args)
    @failed << args
  end

  def mark_retryable(*args)
    @failed << args
  end

  def mark_all_retryable(*args)
    @failed << args
  end

  def all_processed; end
end

def client_identity(format)
  certificate = OpenSSL::X509::Certificate.new(File.read(File.join(CERT_DIR, 'client.crt')))
  key = OpenSSL::PKey::RSA.new(File.read(File.join(CERT_DIR, 'client.key')))
  if format == :pkcs12
    der = OpenSSL::PKCS12.create('placeholder', 'rpush-client', key, certificate).to_der
    [der, 'placeholder']
  else
    pem = File.read(File.join(CERT_DIR, 'client.crt')) + File.read(File.join(CERT_DIR, 'client.key'))
    [pem, nil]
  end
end

def certificate_app(environment:, format: :pem)
  material, password = client_identity(format)
  Struct.new(:name, :environment, :certificate, :password, :bundle_id, :feedback_enabled).new(
    'probe', environment, material, password, 'com.example.probe', true
  )
end

def token_app(environment:)
  key = OpenSSL::PKey::EC.generate('prime256v1')
  Struct.new(:name, :environment, :bundle_id, :apn_key, :apn_key_id, :team_id).new(
    'probe', environment, 'com.example.probe', key.to_pem, 'PROBEKEY', 'PROBE'
  )
end

def notification_for(alert:, device_token:)
  Struct.new(:id, :alert, :device_token, :data) do
    def content_available?
      false
    end

    def as_json(*)
      { 'aps' => { 'alert' => alert } }
    end

    def to_binary(*)
      json = JSON.dump(as_json)
      frame = +''
      frame << [1, 32, device_token].pack('cnH*')
      frame << [2, json.bytesize, json].pack('cna*')
      frame << [3, 4, id].pack('cnN')
      frame << [4, 4, 0].pack('cnN')
      frame << [5, 1, 10].pack('cnc')
      [2, frame.bytesize].pack('cN') + frame
    end
  end.new(41, alert, device_token, nil)
end

def expose_http2(dispatcher, notification)
  batch = RecordingBatch.new(notification)
  payload = Struct.new(:batch).new(batch)
  thread = Thread.new do
    dispatcher.dispatch(payload)
  rescue StandardError
    nil
  end
  deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 8
  sleep 0.02 until !thread.alive? || Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
  dispatcher.cleanup
  thread.join(2)
  raise 'delivery did not finish' if thread.alive?
end

def peer_saw_notification?(peer, alert:, device_token:)
  text = peer.raw + peer.bodies.join + peer.paths.join
  text.include?(alert) || text.include?(device_token) || peer.paths.any? { |path| path.include?(device_token) }
end

def with_rogue_peer(certificate, protocol, reply: nil)
  peer = RogueApplePeer.new(File.join(CERT_DIR, "#{certificate}.crt"),
                            File.join(CERT_DIR, "#{certificate}.key"),
                            protocol: protocol, reply: reply).start
  yield peer
ensure
  peer.stop if peer
  ApplePeerRedirect.port = nil
end

RSpec.describe 'Apple push TLS peer authentication' do
  let(:alert) { 'probe-alert-7f3a9c' }
  let(:device_token) { 'ab' * 32 }

  after do
    ApplePeerRedirect.port = nil
  end

  describe 'certificate-based HTTP/2 (ApnsHttp2)' do
    it 'does not send the notification to an untrusted certificate for the Apple host' do
      with_rogue_peer('untrusted-apple', :http2) do |peer|
        app = certificate_app(environment: 'production', format: :pem)
        notification = notification_for(alert: alert, device_token: device_token)
        dispatcher = Rpush::Daemon::Dispatcher::ApnsHttp2.new(app, Rpush::Daemon::Apns2::Delivery)
        expose_http2(dispatcher, notification)
        expect(peer_saw_notification?(peer, alert: alert, device_token: device_token)).to eq(false)
      end
    end

    it 'does not send the notification to an untrusted certificate for the sandbox host' do
      with_rogue_peer('untrusted-apple', :http2) do |peer|
        app = certificate_app(environment: 'sandbox', format: :pkcs12)
        notification = notification_for(alert: alert, device_token: device_token)
        dispatcher = Rpush::Daemon::Dispatcher::ApnsHttp2.new(app, Rpush::Daemon::Apns2::Delivery)
        expose_http2(dispatcher, notification)
        expect(peer_saw_notification?(peer, alert: alert, device_token: device_token)).to eq(false)
      end
    end

    it 'does not send the notification to a trusted certificate issued for a different name' do
      with_rogue_peer('wrong-name', :http2) do |peer|
        app = certificate_app(environment: 'production', format: :pem)
        notification = notification_for(alert: alert, device_token: device_token)
        dispatcher = Rpush::Daemon::Dispatcher::ApnsHttp2.new(app, Rpush::Daemon::Apns2::Delivery)
        expose_http2(dispatcher, notification)
        expect(peer_saw_notification?(peer, alert: alert, device_token: device_token)).to eq(false)
      end
    end
  end

  describe 'token-based HTTP/2 (Apnsp8Http2)' do
    it 'does not send the notification to an untrusted certificate for the Apple host' do
      with_rogue_peer('untrusted-apple', :http2) do |peer|
        app = token_app(environment: 'production')
        notification = notification_for(alert: alert, device_token: device_token)
        dispatcher = Rpush::Daemon::Dispatcher::Apnsp8Http2.new(app, Rpush::Daemon::Apnsp8::Delivery)
        expose_http2(dispatcher, notification)
        expect(peer_saw_notification?(peer, alert: alert, device_token: device_token)).to eq(false)
      end
    end

    it 'does not send the notification to a trusted certificate issued for a different name' do
      with_rogue_peer('wrong-name', :http2) do |peer|
        app = token_app(environment: 'sandbox')
        notification = notification_for(alert: alert, device_token: device_token)
        dispatcher = Rpush::Daemon::Dispatcher::Apnsp8Http2.new(app, Rpush::Daemon::Apnsp8::Delivery)
        expose_http2(dispatcher, notification)
        expect(peer_saw_notification?(peer, alert: alert, device_token: device_token)).to eq(false)
      end
    end
  end

  describe 'legacy binary connection (TcpConnection)' do
    it 'does not send the notification to an untrusted certificate for the Apple gateway' do
      with_rogue_peer('untrusted-apple', :bytes) do |peer|
        app = certificate_app(environment: 'production')
        notification = notification_for(alert: alert, device_token: device_token)
        host, port = Rpush::Daemon::Apns::HOSTS.fetch(app.environment.to_sym)
        connection = Rpush::Daemon::TcpConnection.new(app, host, port)
        batch = RecordingBatch.new(notification)
        begin
          Rpush::Daemon::Apns::Delivery.new(app, connection, batch).perform
        rescue Rpush::Daemon::TcpConnectionError
          nil
        end
        sleep 0.2
        token_bytes = [device_token].pack('H*')
        expect(peer.raw.include?(alert) || peer.raw.include?(token_bytes)).to eq(false)
      end
    end

    it 'does not send the notification to a trusted certificate issued for a different name' do
      with_rogue_peer('wrong-name', :bytes) do |peer|
        app = certificate_app(environment: 'sandbox')
        notification = notification_for(alert: alert, device_token: device_token)
        host, port = Rpush::Daemon::Apns::HOSTS.fetch(app.environment.to_sym)
        connection = Rpush::Daemon::TcpConnection.new(app, host, port)
        batch = RecordingBatch.new(notification)
        begin
          Rpush::Daemon::Apns::Delivery.new(app, connection, batch).perform
        rescue Rpush::Daemon::TcpConnectionError
          nil
        end
        sleep 0.2
        token_bytes = [device_token].pack('H*')
        expect(peer.raw.include?(alert) || peer.raw.include?(token_bytes)).to eq(false)
      end
    end
  end

  describe 'legacy feedback connection (FeedbackReceiver)' do
    it 'does not accept feedback from an untrusted certificate for the Apple feedback host' do
      attacker_token = 'cd' * 32
      token_bytes = [attacker_token].pack('H*')
      reply = [Time.now.to_i].pack('N') + [token_bytes.bytesize].pack('n') + token_bytes
      with_rogue_peer('untrusted-apple', :bytes, reply: reply) do |_peer|
        recorded = []
        store = Object.new
        store.define_singleton_method(:create_apns_feedback) do |failed_at, token, app|
          recorded << [failed_at, token, app]
          Object.new
        end
        Rpush::Daemon.store = store
        app = certificate_app(environment: 'production')
        Rpush::Daemon::Apns::FeedbackReceiver.new(app).check_for_feedback
        expect(recorded.map { |_, token, _| token }).not_to include(attacker_token)
      end
    end
  end
end
