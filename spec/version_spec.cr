require "./spec_helper"

describe KrikriAwsSsm do
  it "exposes the shard version" do
    assert_equal "1.0.2", KrikriAwsSsm::VERSION
  end
end
