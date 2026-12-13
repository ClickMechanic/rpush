require 'fileutils'
require 'tmpdir'

module Rpush
  module Daemon
    module Rpc
      class UnsafeSocketDir < StandardError; end

      def self.socket_path(pid = Process.pid)
        File.join(socket_dir, "rpush.#{pid}.sock")
      end

      # Kept next to the pid file so the status client can find it, and private
      # to the daemon user so no other account can occupy the socket path.
      def self.socket_dir
        pid_file = Rpush.config.pid_file
        if pid_file.blank?
          File.join(Dir.tmpdir, "rpush-rpc-#{Process.euid}")
        else
          File.join(File.dirname(File.expand_path(pid_file)), 'rpush-rpc')
        end
      end

      def self.prepare_socket_dir(dir)
        FileUtils.mkdir_p(File.dirname(dir))
        begin
          Dir.mkdir(dir, 0o700)
        rescue Errno::EEXIST # rubocop:disable Lint/HandleExceptions
        end

        stat = File.lstat(dir)
        unless stat.directory? && stat.uid == Process.euid
          raise UnsafeSocketDir, "#{dir} is not a directory owned by uid #{Process.euid}"
        end
        File.chmod(0o700, dir) unless (stat.mode & 0o077).zero?
        dir
      end
    end
  end
end
