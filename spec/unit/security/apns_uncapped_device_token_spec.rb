# encoding: US-ASCII

require "unit_spec_helper"

# Security property: a client-supplied APNs device token must not be retained
# or copied into a delivery buffer in proportion to its length. Legitimate
# tokens in this suite are short (the existing examples use 108 hex characters).
# The two tokens below are both far past that, and different sizes, so a fix
# passes whether it rejects them or keeps a bounded value, and fails while the
# stored value or the delivery buffer still grows with the attacker token.
describe "APNs device token allocation bounds" do
  let(:smaller_token) { "a" * (128 * 1024) }
  let(:larger_token) { "a" * (2 * 1024 * 1024) }

  def stored_token_size(notification_class, app, token)
    notification = notification_class.new
    notification.app = app
    notification.alert = "hi"
    notification.device_token = token

    begin
      saved = notification.save
    rescue StandardError
      saved = false
    end
    return 0 unless saved && notification.id

    from_row = notification_class.find(notification.id).device_token.to_s.bytesize
    loaded = deliverable_notifications(notification_class).detect { |candidate| candidate.id == notification.id }
    from_feeder = loaded ? loaded.device_token.to_s.bytesize : 0
    [from_row, from_feeder].max
  end

  def deliverable_notifications(notification_class)
    if notification_class.name.include?("ActiveRecord")
      Rpush::Daemon::Store::ActiveRecord.new.deliverable_notifications(50)
    else
      Rpush::Daemon::Store::Redis.new.deliverable_notifications(50)
    end
  end

  def expect_bounded_storage(notification_class, app)
    smaller_size = stored_token_size(notification_class, app, smaller_token)
    larger_size = stored_token_size(notification_class, app, larger_token)

    expect(larger_size).to eq(smaller_size)
    expect(larger_size).to be < smaller_token.bytesize
  end

  def notification_holding(token)
    notification_class = if redis?
                           Rpush::Client::Redis::Apns::Notification
                         else
                           Rpush::Client::ActiveRecord::Apns::Notification
                         end
    notification = notification_class.new
    notification.id = 1
    notification.alert = "hi"
    # Loaded rows assign the column directly. The delivery path must bound the
    # token it was given, not only the value last passed through the setter.
    notification.write_attribute(:device_token, token)
    notification
  end

  def measure_delivery(token)
    notification = notification_holding(token)
    reader, writer = IO.pipe
    pid = Process.fork do
      reader.close
      GC.start
      before = vm_hwm_kb
      output_size = 0
      begin
        output_size = yield(notification).to_i
      rescue StandardError
        output_size = 0
      end
      writer.write("#{vm_hwm_kb - before},#{output_size}")
      writer.close
      exit!(0)
    end
    writer.close
    Process.wait(pid)
    growth, output_size = reader.read.split(",").map(&:to_i)
    { growth: growth, output_size: output_size }
  end

  def vm_hwm_kb
    File.read("/proc/self/status")[/VmHWM:\s+(\d+)/, 1].to_i
  end

  # Growth may include allocator noise. It must not track the extra token bytes.
  def expect_bounded_delivery
    smaller = measure_delivery(smaller_token) { |notification| yield(notification) }
    larger = measure_delivery(larger_token) { |notification| yield(notification) }
    extra_kb = (larger_token.bytesize - smaller_token.bytesize) / 1024

    expect(larger[:output_size]).to eq(smaller[:output_size])
    expect(larger[:output_size]).to be < smaller_token.bytesize
    expect(larger[:growth]).to be < (smaller[:growth] + (extra_kb / 8))
  end

  def legacy_frame_size(notification)
    app = Struct.new(:name).new("ios_app")
    batch = Rpush::Daemon::Batch.new([notification])
    delivery = Rpush::Daemon::Apns::Delivery.new(app, nil, batch)
    delivery.send(:batch_to_binary).bytesize
  end

  def http2_path_size(delivery_class, notification)
    app = Struct.new(:name, :bundle_id).new("ios_app", "com.example.app")
    batch = Rpush::Daemon::Batch.new([notification])
    delivery = if delivery_class == Rpush::Daemon::Apnsp8::Delivery
                 provider = Class.new { def token; "placeholder"; end }.new
                 delivery_class.new(app, nil, provider, batch)
               else
                 delivery_class.new(app, nil, batch)
               end
    delivery.send(:build_request, notification)[:path].bytesize
  end

  describe "ActiveRecord storage" do
    let(:certificate_app) do
      Rpush::Client::ActiveRecord::Apns::App.create!(
        name: "ios-bounds",
        environment: "development",
        certificate: TEST_CERT
      )
    end

    let(:apns2_app) do
      Rpush::Client::ActiveRecord::Apns2::App.create!(
        name: "ios-bounds-2",
        environment: "development",
        certificate: TEST_CERT,
        bundle_id: "com.example.app"
      )
    end

    let(:apnsp8_app) do
      Rpush::Client::ActiveRecord::Apnsp8::App.create!(
        name: "ios-bounds-p8",
        environment: "development",
        apn_key: "placeholder-key",
        apn_key_id: "placeholder-id",
        team_id: "placeholder-team",
        bundle_id: "com.example.app"
      )
    end

    it "does not keep an oversized token on an Apns notification the feeder would load" do
      expect_bounded_storage(Rpush::Client::ActiveRecord::Apns::Notification, certificate_app)
    end

    it "does not keep an oversized token on an Apns2 notification the feeder would load" do
      expect_bounded_storage(Rpush::Client::ActiveRecord::Apns2::Notification, apns2_app)
    end

    it "does not keep an oversized token on an Apnsp8 notification the feeder would load" do
      expect_bounded_storage(Rpush::Client::ActiveRecord::Apnsp8::Notification, apnsp8_app)
    end
  end if active_record?

  describe "Redis storage" do
    let(:certificate_app) do
      Rpush::Client::Redis::Apns::App.create!(
        name: "ios-bounds",
        environment: "development",
        certificate: TEST_CERT
      )
    end

    let(:apns2_app) do
      Rpush::Client::Redis::Apns2::App.create!(
        name: "ios-bounds-2",
        environment: "development",
        certificate: TEST_CERT,
        bundle_id: "com.example.app"
      )
    end

    let(:apnsp8_app) do
      Rpush::Client::Redis::Apnsp8::App.create!(
        name: "ios-bounds-p8",
        environment: "development",
        apn_key: "placeholder-key",
        apn_key_id: "placeholder-id",
        team_id: "placeholder-team",
        bundle_id: "com.example.app"
      )
    end

    it "does not keep an oversized token on an Apns notification the feeder would load" do
      expect_bounded_storage(Rpush::Client::Redis::Apns::Notification, certificate_app)
    end

    it "does not keep an oversized token on an Apns2 notification the feeder would load" do
      expect_bounded_storage(Rpush::Client::Redis::Apns2::Notification, apns2_app)
    end

    it "does not keep an oversized token on an Apnsp8 notification the feeder would load" do
      expect_bounded_storage(Rpush::Client::Redis::Apnsp8::Notification, apnsp8_app)
    end
  end if redis?

  it "does not pack an oversized token into the legacy binary frame" do
    expect_bounded_delivery { |notification| legacy_frame_size(notification) }
  end

  it "does not put an oversized token on the APNs HTTP/2 request path" do
    expect_bounded_delivery { |notification| http2_path_size(Rpush::Daemon::Apns2::Delivery, notification) }
  end

  it "does not put an oversized token on the APNs p8 request path" do
    expect_bounded_delivery { |notification| http2_path_size(Rpush::Daemon::Apnsp8::Delivery, notification) }
  end
end
