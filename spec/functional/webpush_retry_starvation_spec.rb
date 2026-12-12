require 'functional_spec_helper'
require 'stringio'

# A subscriber-controlled push endpoint can answer 429 or 5xx with Retry-After
# of zero or an HTTP-date in the past. Those notifications must not stay due
# and fill every later delivery batch ahead of notifications that have not
# been attempted, including notifications for another app. No fail_after is set.
describe 'Web push retry delay queue starvation' do
  SUBSCRIPTION_KEYS = {
    'auth' => 'DgN9EBia1o057BdhCOGURA',
    'p256dh' => 'BAtxJ--7vHq9IVm8utUB3peJ4lpxRqk1rukCIkVJOomS83QkCnrQ4EyYQsSaCRgy_c8XPytgXxuyAvRJdnTPK4A'
  }.freeze

  let(:attacker_endpoints) do
    [
      'https://attacker.example/push/1',
      'https://attacker.example/push/2'
    ]
  end
  let(:victim_endpoint) { 'https://updates.push.services.mozilla.com/wpush/v2/victim' }
  let(:requested_endpoints) { [] }

  before do
    Rpush.config.batch_size = attacker_endpoints.size

    http = instance_double(Net::HTTP::Persistent, shutdown: nil)
    allow(Net::HTTP::Persistent).to receive(:new).and_return(http)
    allow(http).to receive(:request) do |uri, _request|
      requested_endpoints << uri.to_s
      if attacker_endpoints.include?(uri.to_s)
        attacker_response
      else
        success_response
      end
    end

    attacker_app = Rpush::Webpush::App.create!(name: 'AttackerApp', vapid_keypair: VAPID_KEYPAIR)
    victim_app = Rpush::Webpush::App.create!(name: 'VictimApp', vapid_keypair: VAPID_KEYPAIR)

    attacker_endpoints.each do |endpoint|
      Rpush::Webpush::Notification.create!(
        app: attacker_app,
        registration_ids: [subscription(endpoint)],
        data: { message: 'attacker' }
      )
    end

    @victim = Rpush::Webpush::Notification.create!(
      app: victim_app,
      registration_ids: [subscription(victim_endpoint)],
      data: { message: 'victim' }
    )
    expect(@victim.fail_after).to be_nil
  end

  after do
    Rpush::Daemon::AppRunner.stop
  end

  # Two polls are enough to deliver three notifications when the batch size is
  # two and a notification is not selected again as soon as it is attempted.
  # 429, 500, 502, 503, and 504 are the temporary statuses web push retries.
  [
    ['429', 'Too Many Requests', '0'],
    ['500', 'Internal Server Error', 'Wed, 21 Oct 2015 07:28:00 GMT'],
    ['502', 'Bad Gateway', '0'],
    ['503', 'Service Unavailable', 'Wed, 21 Oct 2015 07:28:00 GMT'],
    ['504', 'Gateway Timeout', '0']
  ].each do |code, reason, retry_after|
    it "delivers a never-attempted notification when endpoints answer #{code} with Retry-After #{retry_after.inspect}" do
      @attacker_response = read_http_response(code, reason, 'Retry-After' => retry_after)

      2.times { deliver_one_batch }

      @victim.reload
      expect(@victim.delivered).to eq(true)
      expect(@victim.failed).not_to eq(true)
      expect(requested_endpoints).to include(victim_endpoint)
    end
  end

  def subscription(endpoint)
    {
      endpoint: endpoint,
      expirationTime: nil,
      keys: SUBSCRIPTION_KEYS
    }
  end

  def success_response
    @success_response ||= read_http_response('201', 'Created', {})
  end

  def attacker_response
    @attacker_response
  end

  def read_http_response(code, reason, headers)
    raw = +"HTTP/1.1 #{code} #{reason}\r\n"
    headers.each { |name, value| raw << "#{name}: #{value}\r\n" }
    raw << "Content-Length: 0\r\n\r\n"
    io = Net::BufferedIO.new(StringIO.new(raw))
    response = Net::HTTPResponse.read_new(io)
    response.reading_body(io, true) {}
    response
  end

  def deliver_one_batch
    Rpush::Daemon.common_init
    Rpush::Daemon::Feeder.enqueue_notifications
  ensure
    Rpush::Daemon::AppRunner.stop
  end
end
