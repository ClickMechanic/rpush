module Rpush
  module Client
    module ActiveModel
      module Apns
        class DeviceTokenFormatValidator < ::ActiveModel::Validator
          # Apple documents device tokens as variable length (currently 32 bytes, up to 100 bytes).
          MAX_LENGTH = 200
          FORMAT = /\A\h+\z/

          def self.valid_device_token?(token)
            token.is_a?(String) && token.bytesize <= MAX_LENGTH && FORMAT.match?(token)
          end

          def self.validate_device_token!(token)
            return if valid_device_token?(token)
            raise InvalidDeviceTokenError, "Device token must be at most #{MAX_LENGTH} hexadecimal characters."
          end

          def validate(record)
            return if self.class.valid_device_token?(record.device_token)
            record.errors.add :device_token, "is invalid"
          end
        end

        class InvalidDeviceTokenError < StandardError; end
      end
    end
  end
end
