module Rpush
  module Client
    module ActiveModel
      class ChannelUriSizeValidator < ::ActiveModel::Validator
        # Windows channel URIs are supplied by the device; WNS documents them as
        # at most 2048 characters. Anything larger is refused before it is stored.
        MAX_BYTES = 2048

        def validate(record)
          uri = record.uri
          return if uri.nil? || uri.to_s.bytesize <= MAX_BYTES
          record.errors.add :uri, "cannot be larger than #{MAX_BYTES} bytes."
        end
      end
    end
  end
end
