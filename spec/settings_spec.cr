require "./spec_helper"

describe KrikriAwsSsm::Settings do
  # Measured live (docs/protocol.md, Throughput): ~65 frames in flight, below
  # the ~72-75 frame edge where the agent starts dropping input.
  it "defaults the send window to 72 KiB of encoded frames" do
    assert_equal 72_i64 * 1024, KrikriAwsSsm::Settings.new("i-0123456789").send_window_bytes
  end

  it "defaults the retransmission floor to Reliability::MIN_RTO" do
    assert_equal KrikriAwsSsm::Reliability::MIN_RTO,
      KrikriAwsSsm::Settings.new("i-0123456789").min_retransmission_timeout
  end

  it "accepts a retransmission floor up to Reliability::MAX_RTO" do
    settings = KrikriAwsSsm::Settings.new("i-0123456789",
      min_retransmission_timeout: KrikriAwsSsm::Reliability::MAX_RTO)
    assert_equal 1.second, settings.min_retransmission_timeout
  end

  it "rejects a non-positive or too large retransmission floor" do
    [Time::Span.zero, -1.millisecond, 1001.milliseconds].each do |floor|
      assert_raises(KrikriAwsSsm::ConfigurationError) do
        KrikriAwsSsm::Settings.new("i-0123456789", min_retransmission_timeout: floor)
      end
    end
  end

  it "never reveals credentials from to_s or inspect" do
    settings = KrikriAwsSsm::Settings.new("i-0123456789",
      credentials: KrikriAwsSsm::Credentials.new("AKIDEXAMPLE", "super-secret", "session-token"))

    [settings.to_s, settings.inspect].each do |text|
      refute_includes text, "super-secret"
      refute_includes text, "session-token"
      assert_includes text, "i-0123456789"
    end
  end
end
