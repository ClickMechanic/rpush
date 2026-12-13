require 'unit_spec_helper'

# A Windows channel address is chosen by the client that registers for push.
# These examples are the security spec for that address: a multi-megabyte
# http(s) value must be refused before it is stored, and a value already in
# the store must not be materialized by the feeder. They fail while that
# limit is missing.
describe 'Windows channel address exhaustion' do
  # Large enough that one address can exhaust the push process, and far above
  # any bound that still leaves a normal channel address usable.
  ATTACK_CHANNEL_BYTES = 2 * 1024 * 1024
  ORDINARY_CHANNEL = 'https://db5.notify.windows.com/?token=TOKEN'.freeze

  let(:logger) { double(Rpush::Logger, error: nil, warn: nil, internal_logger: nil) }
  let(:store) do
    if active_record?
      Rpush.config.embedded = true
      Rpush::Daemon::Store::ActiveRecord.new
    else
      Rpush::Daemon::Store::Redis.new
    end
  end

  before do
    allow(Rpush).to receive_messages(logger: logger)
  end

  def attack_channel(scheme)
    "#{scheme}://channel.example/" + ('x' * ATTACK_CHANNEL_BYTES)
  end

  def build_notification(klass, uri)
    app = if klass.name.include?('Wpns')
            Rpush::Wpns::App.create!(name: "wpns-#{SecureRandom.hex(4)}")
          else
            Rpush::Wns::App.create!(
              name: "wns-#{SecureRandom.hex(4)}",
              client_id: 'client-id-placeholder',
              client_secret: 'client-secret-placeholder'
            )
          end
    notification = klass.new
    notification.app = app
    notification.uri = uri
    if klass.name.include?('Badge')
      notification.badge = 1
    else
      notification.data = { title: 'MyApp', body: 'hello' }
    end
    notification
  end

  def persisted_channel_bytes
    if active_record?
      ActiveRecord::Base.connection.select_value(
        'SELECT COALESCE(MAX(octet_length(uri)), 0) FROM rpush_notifications'
      ).to_i
    else
      Modis.with_connection do |redis|
        redis.eval(<<~LUA).to_i
          local max = 0
          local keys = redis.call('KEYS', 'rpush:notifications:*')
          for _, key in ipairs(keys) do
            local kind = redis.call('TYPE', key)
            local name = type(kind) == 'table' and kind.ok or kind
            if name == 'hash' then
              local len = redis.call('HSTRLEN', key, 'uri')
              if len > max then max = len end
            end
          end
          return max
        LUA
      end
    end
  end

  def plant_attack_channel(notification, scheme)
    if active_record?
      connection = ActiveRecord::Base.connection
      prefix = connection.quote("#{scheme}://channel.example/")
      connection.execute(<<~SQL)
        UPDATE rpush_notifications
        SET uri = #{prefix} || repeat('x', #{ATTACK_CHANNEL_BYTES})
        WHERE id = #{notification.id.to_i}
      SQL
    else
      key = notification.send(:key)
      Modis.with_connection do |redis|
        redis.eval(<<~LUA, keys: [key], argv: ["#{scheme}://channel.example/", ATTACK_CHANNEL_BYTES.to_s])
          local body = ARGV[1] .. string.rep('x', tonumber(ARGV[2]))
          local len = #body
          local header = string.char(0xdb,
            math.floor(len / 16777216) % 256,
            math.floor(len / 65536) % 256,
            math.floor(len / 256) % 256,
            len % 256)
          redis.call('HSET', KEYS[1], 'uri', header .. body)
          return 1
        LUA
      end
    end
  end

  def bytes_retained_in_large_strings
    total = 0
    ObjectSpace.each_object(String) do |value|
      size = value.bytesize
      total += size if size >= ATTACK_CHANNEL_BYTES / 2
    end
    total
  end

  [
    Rpush::Wns::Notification,
    Rpush::Wns::RawNotification,
    Rpush::Wns::BadgeNotification,
    Rpush::Wpns::Notification
  ].each do |klass|
    %w[https http].each do |scheme|
      it "refuses a multi-megabyte #{scheme} channel address on #{klass.name.split('::').last(2).join('::')}" do
        notification = build_notification(klass, attack_channel(scheme))

        expect(notification.valid?).to eq(false)
        expect(notification.errors[:uri]).not_to be_empty

        saved = false
        begin
          saved = notification.save
        rescue StandardError
          saved = false
        end

        expect(saved).to eq(false)
        expect(notification.new_record?).to eq(true)
        expect(persisted_channel_bytes).to be < (ATTACK_CHANNEL_BYTES / 2)
      end
    end
  end

  it 'still accepts an ordinary channel address' do
    notification = build_notification(Rpush::Wns::Notification, ORDINARY_CHANNEL)
    expect(notification.save).to eq(true)
    expect(notification.uri.bytesize).to be < 1024
  end

  it 'does not materialize a stored multi-megabyte channel address when the feeder loads deliverable notifications' do
    ordinary = build_notification(Rpush::Wns::Notification, ORDINARY_CHANNEL)
    expect(ordinary.save).to eq(true)

    oversized_wns = build_notification(Rpush::Wns::Notification, ORDINARY_CHANNEL)
    oversized_wpns = build_notification(Rpush::Wpns::Notification, 'http://sn1.notify.live.net/')
    expect(oversized_wns.save).to eq(true)
    expect(oversized_wpns.save).to eq(true)
    plant_attack_channel(oversized_wns, 'https')
    plant_attack_channel(oversized_wpns, 'http')

    expect(persisted_channel_bytes).to be > ATTACK_CHANNEL_BYTES

    GC.start
    GC.disable
    before = bytes_retained_in_large_strings
    loaded = nil
    error = nil
    begin
      loaded = store.deliverable_notifications(10)
    rescue StandardError => e
      error = e
    ensure
      after = bytes_retained_in_large_strings
      GC.enable
    end

    expect(error).to be_nil
    expect(after - before).to be < (ATTACK_CHANNEL_BYTES / 2)
    expect(loaded.map(&:id)).to include(ordinary.id)
    loaded.each do |notification|
      expect(notification.uri.to_s.bytesize).to be < (ATTACK_CHANNEL_BYTES / 2)
    end
    expect(loaded.map(&:id)).not_to include(oversized_wns.id, oversized_wpns.id)
  end
end
