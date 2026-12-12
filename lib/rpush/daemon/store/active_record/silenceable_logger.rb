require 'delegate'

module Rpush
  module Daemon
    module Store
      class ActiveRecord
        # Gives loggers without ActiveSupport's #silence (e.g. a plain ::Logger set
        # via config.logger) a thread-local way to drop debug records.
        class SilenceableLogger < SimpleDelegator
          SILENCED_KEY = :rpush_active_record_logger_silenced

          def silence(*)
            previous = Thread.current[SILENCED_KEY]
            Thread.current[SILENCED_KEY] = true
            yield self
          ensure
            Thread.current[SILENCED_KEY] = previous
          end

          def debug?
            !silenced? && __getobj__.debug?
          end

          def debug(*args, &block)
            return true if silenced?
            __getobj__.debug(*args, &block)
          end

          private

          def silenced?
            Thread.current[SILENCED_KEY] == true
          end
        end
      end
    end
  end
end
