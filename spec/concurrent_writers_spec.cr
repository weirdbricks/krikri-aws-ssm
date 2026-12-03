require "./spec_helper"

describe KrikriAwsSsm::Reliability do
  it "wakes every blocked room waiter on one notification" do
    reliability = KrikriAwsSsm::Reliability.new
    reliability.track(reliability.allocate, Bytes.new(8))
    woke = Channel(Time::Span).new(8)
    started = Time.instant
    8.times { spawn { reliability.await_room; woke.send(Time.instant - started) } }
    sleep 10.milliseconds
    reliability.acknowledge(0_i64)
    latencies = Array(Time::Span).new
    8.times do
      select
      when span = woke.receive
        latencies << span
      when timeout(2.seconds)
        flunk "waiter did not wake"
      end
    end
    # Woken by the broadcast, not the 100ms fallback timeout.
    assert latencies.max < 90.milliseconds
  end

  it "keeps sequences unique and the window enforced across concurrent writers" do
    reliability = KrikriAwsSsm::Reliability.new
    window = 4
    total = 200
    seen = Channel(Int64).new(total)
    done = Channel(Nil).new
    violations = Atomic(Int32).new(0)
    mutex = Mutex.new
    8.times do
      spawn do
        (total // 8).times do
          loop do
            admitted = mutex.synchronize do
              next false unless reliability.pending < window
              sequence = reliability.allocate
              reliability.track(sequence, Bytes.new(1))
              violations.add(1) if reliability.pending > window
              seen.send(sequence)
              true
            end
            break if admitted
            reliability.await_room
          end
        end
        done.send(nil)
      end
    end
    spawn do
      acked = 0
      while acked < total
        sequence = reliability.pending_sequences.first?
        if sequence && reliability.acknowledge(sequence)
          acked += 1
        else
          sleep 100.microseconds
        end
      end
    end
    8.times { done.receive }
    sequences = Array(Int64).new(total) { seen.receive }
    assert_equal total, sequences.uniq.size
    assert_equal 0, violations.get
  end
end
