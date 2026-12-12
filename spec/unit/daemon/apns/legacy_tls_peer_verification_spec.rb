# These examples fail while the legacy APNs socket accepts an untrusted peer.
# They pass once that peer cannot read notification frames or supply feedback
# and error tuples that the daemon applies.
require 'socket'
require 'openssl'
require 'timeout'
require 'logger'
require 'active_support/all'
require 'multi_json'

module Rpush
  def self.root
    Dir.pwd
  end unless respond_to?(:root)
end

require 'rpush/deprecatable'
require 'rpush/configuration'
require 'rpush/multi_json_helper'
require 'rpush/reflection_collection'
require 'rpush/reflection_public_methods'
require 'rpush/reflectable'
require 'rpush/logger'
require 'rpush/client/active_model/notification'
require 'rpush/client/active_model/apns/notification'
require 'rpush/daemon'

module Rpush
  module Client
    module ActiveModel
      module Apns
        class DeviceTokenFormatValidator; end unless const_defined?(:DeviceTokenFormatValidator, false)
        class NotificationPayloadSizeValidator; end unless const_defined?(:NotificationPayloadSizeValidator, false)
      end
    end
  end
end

module Rpush
  def self.logger
    @logger ||= Rpush::Logger.new
  end unless respond_to?(:logger)
end

RSpec.describe 'legacy APNs TLS peer authentication' do
  HOSTS_MARKER = 'rpush-legacy-tls-peer-verification'.freeze
  APPLE_NAMES = %w[
    gateway.push.apple.com
    feedback.push.apple.com
    gateway.sandbox.push.apple.com
    feedback.sandbox.push.apple.com
  ].freeze
  ALERT = 'legacy-alert-marker'.freeze
  TOKEN_HEX = ('ab' * 32).freeze

  class RecordingStore
    attr_reader :feedback, :failed_ids

    def initialize
      @feedback = []
      @failed_ids = []
    end

    def create_apns_feedback(failed_at, device_token, app)
      @feedback << [failed_at, device_token, app]
      :recorded
    end

    def mark_ids_failed(ids, code, description, time)
      @failed_ids << [ids, code, description, time]
    end

    def translate_integer_notification_id(id)
      id
    end

    def mark_delivered(*); end

    def mark_batch_delivered(*); end

    def mark_failed(*); end

    def mark_batch_failed(*); end

    def mark_retryable(*); end

    def mark_batch_retryable(*); end

    def release_connection; end
  end

  class LegacyNotification
    def self.validates(*)
    end

    def self.validates_with(*)
    end

    include Rpush::MultiJsonHelper
    include Rpush::Client::ActiveModel::Notification
    include Rpush::Client::ActiveModel::Apns::Notification

    attr_accessor :device_token, :id, :expiry, :priority, :alert, :data,
                  :badge, :sound, :category, :url_args, :thread_id

    def content_available?
      false
    end

    def delivered
      false
    end

    def failed
      false
    end
  end

  App = Struct.new(
    :name, :certificate, :password, :environment, :feedback_enabled, :id,
    keyword_init: true
  )

  before(:all) do
    Rpush.config.logger = Logger.new(File::NULL)
    Rpush.config.log_level = Logger::FATAL
    Rpush.config.foreground = false
    Rpush.config.foreground_logging = false
    pin_apple_hosts
  end

  after(:all) do
    unpin_apple_hosts
  end

  let(:store) { RecordingStore.new }
  let(:token_bin) { [TOKEN_HEX].pack('H*') }
  let(:client_pem) { generate_client_pem }
  let(:notification) do
    LegacyNotification.new.tap do |record|
      record.device_token = TOKEN_HEX
      record.id = 42
      record.alert = ALERT
    end
  end

  before do
    Rpush::Daemon.store = store
    Rpush.config.push = false
  end

  %w[production sandbox].each do |environment|
    it "does not deliver a notification frame to an untrusted #{environment} gateway" do
      app = legacy_app(environment)
      host, port = Rpush::Daemon::Apns::HOSTS[environment.to_sym]
      require_loopback!(host, port)
      context = impostor_context([host])
      raise 'impostor certificate is trusted by the system store' if system_store_trusts?(context.cert)

      bytes = capture_peer(port, context) do
        connection = Rpush::Daemon::TcpConnection.new(app, host, port)
        batch = Rpush::Daemon::Batch.new([notification])
        delivery = Rpush::Daemon::Apns::Delivery.new(app, connection, batch)
        begin
          delivery.perform
        rescue StandardError
          nil
        ensure
          connection.close
        end
      end

      expect(bytes).not_to include(ALERT)
      expect(bytes).not_to include(token_bin)
    end

    it "does not store feedback read from an untrusted #{environment} feedback service" do
      app = legacy_app(environment)
      host, port = Rpush::Daemon::Apns::FeedbackReceiver::HOSTS[environment.to_sym]
      require_loopback!(host, port)
      context = impostor_context([host])
      raise 'impostor certificate is trusted by the system store' if system_store_trusts?(context.cert)
      tuple = [Time.utc(2020, 1, 2).to_i, 32].pack('Nn') + token_bin

      capture_peer(port, context, reply: tuple) do
        Rpush::Daemon::Apns::FeedbackReceiver.new(app).check_for_feedback
      end

      stored_tokens = store.feedback.map { |_, device_token, _| device_token }
      expect(stored_tokens).not_to include(TOKEN_HEX)
    end
  end

  it 'does not send a frame when the socket is reconnected to an untrusted gateway' do
    app = legacy_app('production')
    host, port = Rpush::Daemon::Apns::HOSTS[:production]
    require_loopback!(host, port)
    context = impostor_context([host])
    frame = notification.to_binary

    bytes = capture_peer(port, context, accepts: 2) do
      connection = Rpush::Daemon::TcpConnection.new(app, host, port)
      begin
        connection.connect
      rescue StandardError
        nil
      end
      begin
        connection.reconnect
        connection.instance_variable_set(:@connected, true)
        connection.write(frame)
      rescue StandardError
        nil
      ensure
        connection.close
      end
    end

    expect(bytes).not_to include(ALERT)
    expect(bytes).not_to include(token_bin)
  end

  it 'does not apply an error tuple from an untrusted gateway to a notification' do
    app = legacy_app('production')
    host, port = Rpush::Daemon::Apns::HOSTS[:production]
    require_loopback!(host, port)
    Rpush.config.push = true
    context = impostor_context([host])
    dispatcher = Rpush::Daemon::Apns.new_dispatcher(app)
    batch = Rpush::Daemon::Batch.new([notification])
    payload = Rpush::Daemon::QueuePayload.new(batch)
    error_tuple = [8, 8, notification.id].pack('ccN')

    bytes = capture_peer(port, context, reply: error_tuple) do
      begin
        dispatcher.dispatch(payload)
      rescue StandardError
        nil
      end
      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 3
      while store.failed_ids.empty? && Process.clock_gettime(Process::CLOCK_MONOTONIC) < deadline
        sleep 0.05
      end
    end

    failed = store.failed_ids.flat_map(&:first)
    expect(failed).not_to include(notification.id)
    expect(bytes).not_to include(ALERT)
    expect(bytes).not_to include(token_bin)
  ensure
    dispatcher.cleanup if dispatcher
  end

  def legacy_app(environment)
    App.new(
      name: 'legacy',
      certificate: client_pem,
      password: nil,
      environment: environment,
      feedback_enabled: true,
      id: 7
    )
  end

  def generate_client_pem
    key = OpenSSL::PKey::RSA.new(2048)
    cert = OpenSSL::X509::Certificate.new
    cert.version = 2
    cert.serial = 1
    name = OpenSSL::X509::Name.parse('/CN=legacy-client')
    cert.subject = name
    cert.issuer = name
    cert.public_key = key.public_key
    cert.not_before = Time.now - 3600
    cert.not_after = Time.now + (90 * 24 * 3600)
    cert.sign(key, OpenSSL::Digest.new('SHA256'))
    cert.to_pem + key.to_pem
  end

  def impostor_context(dns_names)
    key = OpenSSL::PKey::RSA.new(2048)
    cert = OpenSSL::X509::Certificate.new
    cert.version = 2
    cert.serial = 2
    cert.subject = OpenSSL::X509::Name.parse("/CN=#{dns_names.first}")
    cert.issuer = cert.subject
    cert.public_key = key.public_key
    cert.not_before = Time.now - 3600
    cert.not_after = Time.now + (90 * 24 * 3600)
    factory = OpenSSL::X509::ExtensionFactory.new
    factory.subject_certificate = cert
    factory.issuer_certificate = cert
    cert.add_extension(factory.create_extension('basicConstraints', 'CA:FALSE', true))
    san = dns_names.map { |dns_name| "DNS:#{dns_name}" }.join(',')
    cert.add_extension(factory.create_extension('subjectAltName', san, false))
    cert.sign(key, OpenSSL::Digest.new('SHA256'))
    context = OpenSSL::SSL::SSLContext.new
    context.key = key
    context.cert = cert
    context.verify_mode = OpenSSL::SSL::VERIFY_NONE
    context
  end

  def system_store_trusts?(cert)
    store = OpenSSL::X509::Store.new
    store.set_default_paths
    store.verify(cert)
  end

  def capture_peer(port, context, accepts: 1, reply: nil)
    tcp = TCPServer.new('127.0.0.1', port)
    ssl_server = OpenSSL::SSL::SSLServer.new(tcp, context)
    pieces = Queue.new
    server = Thread.new do
      accepts.times do
        begin
          client = Timeout.timeout(5) { ssl_server.accept }
          data = read_peer(client)
          client.write(reply) if reply
          client.flush if reply
          sleep 0.3 if reply
          pieces << data
          client.close
        rescue StandardError
          pieces << ''.b
        end
      end
    ensure
      ssl_server.close rescue nil
      tcp.close rescue nil
    end

    yield

    server.join(8)
    buffer = +''.b
    accepts.times { buffer << (pieces.pop(true) rescue ''.b) }
    buffer
  end

  def read_peer(ssl)
    buffer = +''.b
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 2
    quiet_until = nil
    while Process.clock_gettime(Process::CLOCK_MONOTONIC) < deadline
      now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      break if quiet_until && now >= quiet_until && !buffer.empty?
      readable, = IO.select([ssl.to_io], nil, nil, 0.2)
      unless readable
        next
      end
      begin
        buffer << ssl.read_nonblock(16 * 1024)
        quiet_until = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 0.2
      rescue IO::WaitReadable
        next
      rescue EOFError, OpenSSL::SSL::SSLError
        break
      end
    end
    buffer
  end

  def require_loopback!(host, port)
    ips = Socket.getaddrinfo(host, port).map { |entry| entry[3] }.uniq
    return if ips == ['127.0.0.1']

    raise "refusing to connect to #{host}: resolved #{ips.join(', ')}"
  end

  def pin_apple_hosts
    return if File.read('/etc/hosts').include?(HOSTS_MARKER)

    line = "127.0.0.1 #{APPLE_NAMES.join(' ')} # #{HOSTS_MARKER}\n"
    IO.popen(['sudo', 'tee', '-a', '/etc/hosts'], 'w', out: File::NULL) { |io| io.write(line) }
  end

  def unpin_apple_hosts
    filtered = File.read('/etc/hosts').lines.reject do |line|
      line.include?(HOSTS_MARKER) || line.include?('rpush-tls-proto')
    end.join
    IO.popen(['sudo', 'tee', '/etc/hosts'], 'w', out: File::NULL) { |io| io.write(filtered) }
  end
end
