require 'functional_spec_helper'
require 'open3'
require 'socket'

# Another local account must not be able to stop the daemon by creating the
# status socket path before the listener binds. The path is derived from the
# process id, which is visible to every account on the host, and the daemon
# reaches the delivery loop only after that bind succeeds.
describe 'daemon status socket startup' do
  ATTACKER = 'rpushsockatk'.freeze

  before(:all) do
    next if system('id', ATTACKER, out: File::NULL, err: File::NULL)

    created = system(
      'sudo', '-n', 'useradd', '--no-create-home', '--shell', '/usr/sbin/nologin', ATTACKER
    )
    raise 'passwordless sudo is required to simulate another local account' unless created
  end

  after do
    stop_daemon(@daemon_thread)
    remove_status_path
    reset_server_singleton
  end

  it 'accepts status and enters the delivery loop when the socket path is free' do
    remove_status_path
    start_daemon
    expect(@startup_error).to be_nil, startup_failure_message
    expect(@daemon_accepted_status).to eq(true), startup_failure_message
    expect(Rpush::Daemon::Feeder.should_stop).to eq(false)
  end

  %w[socket file].each do |kind|
    it "keeps delivering when another local account creates a #{kind} at the status socket path" do
      # Occupy before start, which is the state a local account reaches by
      # watching the process id and creating the path during startup.
      assert_startup_survives_occupation(kind)

      stop_daemon(@daemon_thread)
      @daemon_thread = nil

      # Repeat after the first start so a parent directory created along the
      # way is part of the attack, not only the path as it looked beforehand.
      assert_startup_survives_occupation(kind)
    end
  end

  def assert_startup_survives_occupation(kind)
    result = occupy_status_path(kind)
    if result == :denied
      expect(attacker_can_create_in_parent?).to eq(false)
    end

    start_daemon
    expect(@startup_error).to be_nil, startup_failure_message
    expect(@daemon_accepted_status).to eq(true), startup_failure_message
    expect(Rpush::Daemon::Feeder.should_stop).to eq(false)
  end

  def attacker_can_create_in_parent?
    parent = File.dirname(Rpush::Daemon::Rpc.socket_path)
    script = <<~'RUBY'
      parent = ARGV.fetch(0)
      probe = File.join(parent, ".rpush-probe-#{Process.pid}")
      begin
        File.open(probe, File::WRONLY | File::CREAT | File::EXCL) {}
        File.unlink(probe)
        puts 'writable'
      rescue Errno::EACCES, Errno::EPERM, Errno::ENOENT, Errno::ENOTDIR, Errno::EROFS
        puts 'not_writable'
      end
    RUBY
    stdout, status = Open3.capture2('sudo', '-n', '-u', ATTACKER, 'ruby', '-e', script, '--', parent)
    raise "could not run as #{ATTACKER}: #{stdout}" unless status.success?

    stdout.strip == 'writable'
  end

  def start_daemon
    @startup_error = nil
    @daemon_accepted_status = false
    Rpush.config.embedded = true
    Rpush.config.foreground = true
    Rpush.config.foreground_logging = false
    Rpush.config.logger = ::Logger.new(File::NULL)
    Rpush.logger = nil

    @daemon_thread = Thread.new do
      Rpush::Daemon.start
    rescue StandardError => e
      @startup_error = e
    end

    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 8
    until Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
      break if @startup_error

      if daemon_status_response?
        @daemon_accepted_status = true
        break
      end
      sleep 0.02
    end
  end

  def daemon_status_response?
    client = Rpush::Daemon::Rpc::Client.new(Process.pid)
    status = client.status
    status.is_a?(Hash)
  rescue StandardError
    false
  ensure
    client&.close
  end

  def stop_daemon(thread)
    return unless thread

    begin
      Rpush::Daemon.shutdown if thread.alive?
    rescue StandardError
      nil
    end
    thread.join(5)
    thread.kill if thread.alive?
    thread.join(1)
  end

  def startup_failure_message
    return 'daemon did not accept a status connection' unless @startup_error

    "startup aborted: #{@startup_error.class}: #{@startup_error.message}"
  end

  def occupy_status_path(kind)
    path = Rpush::Daemon::Rpc.socket_path
    remove_status_path
    script = <<~'RUBY'
      require 'socket'
      path, kind = ARGV
      begin
        if kind == 'socket'
          UNIXServer.new(path).close
        else
          File.open(path, File::WRONLY | File::CREAT | File::EXCL) {}
        end
        puts 'occupied'
      rescue Errno::EACCES, Errno::EPERM, Errno::ENOENT, Errno::ENOTDIR, Errno::EEXIST, Errno::EADDRINUSE
        puts 'denied'
      end
    RUBY
    stdout, status = Open3.capture2(
      'sudo', '-n', '-u', ATTACKER, 'ruby', '-e', script, '--', path, kind
    )
    raise "could not run as #{ATTACKER}: #{stdout}" unless status.success?

    case stdout.strip
    when 'occupied', 'denied'
      stdout.strip.to_sym
    else
      raise "unexpected occupier result: #{stdout.inspect}"
    end
  end

  def remove_status_path
    path = Rpush::Daemon::Rpc.socket_path
    return if path.nil? || path.empty?

    begin
      File.unlink(path) if File.exist?(path)
    rescue Errno::EPERM, Errno::EACCES
      system('sudo', '-n', '-u', ATTACKER, 'ruby', '-e', 'File.unlink(ARGV[0]) if File.exist?(ARGV[0])', path)
    end
  end

  def reset_server_singleton
    server_class = Rpush::Daemon::Rpc::Server
    return unless server_class.instance_variable_defined?(:@singleton__instance__)

    server_class.instance_variable_set(:@singleton__instance__, nil)
  end
end
