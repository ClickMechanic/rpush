require 'unit_spec_helper'

# Security property: a Redis poll must not materialize or dequeue more
# notifications than the configured batch, including retries that an
# untrusted web push endpoint scheduled together with Retry-After.
describe 'Redis retry load bound' do
  let(:batch_limit) { 3 }
  let(:store) { Rpush::Daemon::Store::Redis.new }
  let(:clock) { [Time.utc(2026, 1, 1, 0, 0, 0)] }
  let(:app) do
    Rpush::Client::Redis::Webpush::App.create!(
      name: 'webpush',
      vapid_keypair: VAPID_KEYPAIR
    )
  end
  let(:attacker_endpoint) { 'https://push.attacker.test/subscription' }
  let(:subscription) do
    {
      endpoint: attacker_endpoint,
      keys: {
        'auth' => 'DgN9EBia1o057BdhCOGURA',
        'p256dh' => 'BAtxJ--7vHq9IVm8utUB3peJ4lpxRqk1rukCIkVJOomS83QkCnrQ4EyYQsSaCRgy_c8XPytgXxuyAvRJdnTPK4A'
      }
    }
  end
  let(:retry_after_seconds) { 3600 }
  let(:requests) { [] }
  let(:http) do
    http = instance_double(Net::HTTP::Persistent)
    allow(http).to receive(:request) do |uri, _request|
      requests << uri.to_s
      retry_response
    end
    http
  end
  let(:retry_response) do
    response = Net::HTTPServiceUnavailable.new('1.1', '503', 'Service Unavailable')
    response['Retry-After'] = retry_after_seconds.to_s
    response
  end

  def current_time
    clock[0]
  end

  def advance_to_retry_deadline
    clock[0] = clock[0] + retry_after_seconds + 1
  end

  def create_notifications(count)
    count.times.map do
      Rpush::Client::Redis::Webpush::Notification.create!(
        app: app,
        registration_ids: [subscription],
        data: { message: 'hello' }
      )
    end
  end

  def retryable_member_ids
    namespace = Rpush::Client::Redis::Notification.absolute_retryable_namespace
    Modis.with_connection do |redis|
      redis.zrange(namespace, 0, -1)
    end.map(&:to_s)
  end

  def notification_instance_count
    ObjectSpace.each_object(Rpush::Client::Redis::Notification).count
  end

  # One feeder poll: same limit the daemon passes to the store.
  def poll_deliverable
    queued = Rpush::Daemon::AppRunner.total_queued
    limit = Rpush.config.batch_size - queued
    return [] if limit <= 0

    store.deliverable_notifications(limit)
  end

  def deliver_polled(notes)
    batch = Rpush::Daemon::Batch.new(notes)
    notes.each do |notification|
      Rpush::Daemon::Webpush::Delivery.new(app, http, notification, batch).perform
    end
  end

  # Mirrors the attack's first phase: each poll takes a pending batch, the
  # attacker endpoint answers 503 with Retry-After, and that batch is recorded
  # for later. Returns when nothing is deliverable yet.
  def drain_pending_into_future_retries
    loop do
      polled = poll_deliverable
      break if polled.empty?

      expect(polled.size).to be <= batch_limit
      deliver_polled(polled)
    end
  end

  # Keep polling until the queue stays empty. Fails if a poll returns more
  # than the batch, if the same id is delivered twice, or if any id disappears.
  def drain_due_retries(original_ids)
    seen = []
    (original_ids.size + 1).times do
      polled = nil
      instantiated = 0
      GC.disable
      begin
        before = notification_instance_count
        polled = poll_deliverable
        instantiated = notification_instance_count - before
      ensure
        GC.enable
      end
      break if polled.empty?

      expect(polled.size).to be <= batch_limit
      expect(instantiated).to be <= batch_limit
      seen.concat(polled.map { |notification| notification.id.to_s })
    end

    expect(poll_deliverable).to be_empty
    expect(seen.sort).to eq(original_ids.map(&:to_s).sort)
    expect(seen.uniq.size).to eq(seen.size)
  end

  before do
    Rpush.config.batch_size = batch_limit
    Rpush.config.logger = ::Logger.new(File::NULL)
    Rpush.logger = Rpush::Logger.new
    Rpush::Daemon.store = store
    Rpush::Daemon::AppRunner.instance_variable_set(:@runners, {})
    allow(Time).to receive(:now) { current_time }
  end

  it 'honors a web push Retry-After by leaving the notification queued until that time' do
    notification = create_notifications(1).first

    drain_pending_into_future_retries

    expect(requests).to eq([attacker_endpoint])
    expect(poll_deliverable).to be_empty
    expect(retryable_member_ids).to eq([notification.id.to_s])

    advance_to_retry_deadline

    due = poll_deliverable
    expect(due.map { |item| item.id.to_s }).to eq([notification.id.to_s])
  end

  it 'does not load or drop every due retry when more are due than the batch' do
    notifications = create_notifications(batch_limit + 5)
    original_ids = notifications.map { |notification| notification.id.to_s }

    drain_pending_into_future_retries

    expect(requests).to all(eq(attacker_endpoint))
    expect(requests.size).to eq(notifications.size)
    expect(poll_deliverable).to be_empty
    expect(retryable_member_ids.sort).to eq(original_ids.sort)

    advance_to_retry_deadline

    drain_due_retries(original_ids)
  end

  it 'applies the same batch bound when retries were recorded directly on the Redis store' do
    apns_app = Rpush::Client::Redis::Apns::App.create!(
      name: 'ios',
      environment: 'development',
      certificate: TEST_CERT
    )
    notifications = (batch_limit + 5).times.map do |index|
      Rpush::Client::Redis::Apns::Notification.create!(
        device_token: format('%064x', index + 1),
        app: apns_app
      )
    end
    original_ids = notifications.map { |notification| notification.id.to_s }

    # Take them off the pending set the way the first delivery attempt does,
    # then record a retry that is already due. Every service that retries
    # ends in this store.
    held = []
    loop do
      polled = poll_deliverable
      break if polled.empty?

      expect(polled.size).to be <= batch_limit
      held.concat(polled)
    end
    expect(held.map { |notification| notification.id.to_s }.sort).to eq(original_ids.sort)
    held.each do |notification|
      store.mark_retryable(notification, current_time - 1)
    end

    drain_due_retries(original_ids)
  end
end if redis?
