module KrikriAwsSsm
  # Splits client input into `input_stream_data` payloads. The default matches
  # `config.StreamDataPayloadSize` in the reference plugin and the agent's
  # `StdinBufferLimit`.
  module Chunker
    extend self

    # Yields consecutive slices of at most `size` bytes without building an
    # intermediate array. Yields nothing for empty input.
    def each_chunk(bytes : Bytes, size : Int32, &) : Nil
      raise ArgumentError.new("chunk size must be positive") unless size > 0

      offset = 0
      while offset < bytes.size
        count = Math.min(size, bytes.size - offset)
        yield bytes[offset, count]
        offset += count
      end
    end

    def chunks(bytes : Bytes, size : Int32) : Array(Bytes)
      result = [] of Bytes
      each_chunk(bytes, size) { |chunk| result << chunk }
      result
    end
  end
end
