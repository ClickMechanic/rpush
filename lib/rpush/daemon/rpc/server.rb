require 'socket'
require 'singleton'

module Rpush
  module Daemon
    module Rpc
      class Server
        include Singleton
        include Loggable
        include Reflectable

        def self.start
          instance.start
        end

        def self.stop
          instance.stop
        end

        def start
          @stop = false
          @thread = nil
          path = Rpc.socket_path
          server = bind(path)
          @socket_path = path

          @thread = Thread.new(server) do |srv|
            begin
              loop do
                socket = srv.accept
                break if @stop
                read_loop(socket)
              end

              srv.close
            rescue StandardError => e
              log_error(e)
            ensure
              File.unlink(path) if File.exist?(path)
            end
          end
        rescue StandardError => e
          # The status socket is optional; failing to bind it must not stop delivery.
          log_error("[rpc:server] Status socket unavailable: #{e.class}: #{e.message}")
        end

        def stop
          return unless @thread
          @stop = true
          UNIXSocket.new(@socket_path).close
          @thread.join
        rescue StandardError => e
          log_error(e)
        end

        private

        def bind(path)
          Rpc.prepare_socket_dir(File.dirname(path))
          # Only the daemon user can write in the private directory, so anything
          # already at the path is a stale socket from an earlier run.
          begin
            File.unlink(path)
          rescue Errno::ENOENT # rubocop:disable Lint/HandleExceptions
          end
          UNIXServer.new(path)
        end

        def read_loop(socket)
          loop do
            line = socket.gets
            break unless line

            begin
              cmd, args = JSON.load(line)
              log_debug("[rpc:server] #{cmd.to_sym.inspect}, args: #{args.inspect}")
              response = process(cmd, args)
              socket.puts(JSON.dump(response))
            rescue StandardError => e
              log_error(e)
              reflect(:error, e)
            end
          end

          socket.close
        end

        def process(cmd, args) # rubocop:disable Lint/UnusedMethodArgument
          case cmd
          when 'status'
            status
          end
        end

        def status
          Rpush::Daemon::AppRunner.status
        end
      end
    end
  end
end
