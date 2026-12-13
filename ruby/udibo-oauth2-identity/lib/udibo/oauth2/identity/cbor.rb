# frozen_string_literal: true

module Udibo
  module OAuth2
    module Identity
      # Bounded CBOR reader for WebAuthn. Byte strings retain binary encoding.
      class Cbor
        def initialize(data, minimal: true)
          @data = data.b
          @offset = 0
          @minimal = minimal
        end

        def take(length)
          raise ArgumentError if length > @data.bytesize - @offset

          chunk = @data.byteslice(@offset, length).to_s
          @offset += length
          chunk
        end

        def encoded_item
          start = @offset
          item
          @data.byteslice(start, @offset - start).to_s
        end

        def finish
          raise ArgumentError unless @offset == @data.bytesize
        end

        def item(depth = 0)
          raise ArgumentError if depth > 16

          header = take(1).getbyte(0).to_i
          major = header >> 5
          info = header & 31
          return simple(info) if major == 7

          value = argument(info)
          case major
          when 0 then value
          when 1 then -1 - value
          when 2 then take(value)
          when 3
            text = take(value).force_encoding(Encoding::UTF_8)
            raise ArgumentError unless text.valid_encoding? && (!@minimal || text.ascii_only?)

            text
          when 4, 5
            raise ArgumentError if value > 64
            return Array.new(value) { item(depth + 1) } if major == 4

            # @type var map: Hash[untyped, untyped]
            map = {}
            value.times do
              key = item(depth + 1)
              raise ArgumentError unless key.is_a?(Integer) || (key.is_a?(String) && key.encoding == Encoding::UTF_8)
              raise ArgumentError if map.key?(key)

              map[key] = item(depth + 1)
            end
            map
          else raise ArgumentError
          end
        end

        private

        def argument(info)
          return info if info < 24
          raise ArgumentError if info > 27

          width = 1 << (info - 24)
          value = take(width).unpack1("H*").to_s.to_i(16)
          if @minimal
            minimum = width == 1 ? 24 : 1 << (width * 4)
            raise ArgumentError if value < minimum || value > (2**53) - 1
          end
          value
        end

        def simple(info)
          case info
          when 20 then false
          when 21 then true
          when 22, 23 then nil
          when 25..27
            raise ArgumentError if @minimal

            take(1 << (info - 24))
            :float
          else raise ArgumentError
          end
        end
      end
      private_constant :Cbor
    end
  end
end
