require "./spec_helper"

describe KrikriAwsSsm do
  it "exposes the shard version" do
    assert_equal "1.2.0", KrikriAwsSsm::VERSION
  end
end
