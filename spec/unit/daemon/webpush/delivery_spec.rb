require 'unit_spec_helper'

describe Rpush::Daemon::Webpush::Delivery do
  let(:app) { Rpush::Webpush::App.create!(name: 'MyApp', vapid_keypair: VAPID_KEYPAIR) }

  # Push subscription information as received from a client browser when the
  # user subscribed to push notifications.
  let(:device_reg) {
    { endpoint: 'https://webpush-provider.example.org/push/some-id',
      keys: {'auth' => 'DgN9EBia1o057BdhCOGURA', 'p256dh' => 'BAtxJ--7vHq9IVm8utUB3peJ4lpxRqk1rukCIkVJOomS83QkCnrQ4EyYQsSaCRgy_c8XPytgXxuyAvRJdnTPK4A'} }
  }

  let(:data) { { message: 'some message' } }
  let(:notification) { Rpush::Webpush::Notification.create!(app: app, registration_ids: [device_reg], data: data) }
  let(:batch) { instance_double('Rpush::Daemon::Batch', notification_processed: nil) }
  let(:response) { instance_double('Net::HTTPResponse', code: response_code, header: response_header, body: response_body) }
  let(:response_code) { 201 }
  let(:response_header) { {} }
  let(:response_body) { nil }
  let(:http) { instance_double('Net::HTTP::Persistent', request: response) }
  let(:logger) { instance_double('Rpush::Logger', error: nil, info: nil, warn: nil, internal_logger: nil) }
  let(:now) { Time.parse('2020-10-13 00:00:00 UTC') }

  before do
    allow(Rpush).to receive_messages(logger: logger)
    allow(Time).to receive_messages(now: now)
  end

  subject(:delivery) { described_class.new(app, http, notification, batch) }

  describe '#perform' do
    shared_examples 'process notification' do
      it 'invoke batch.notification_processed' do
        subject.perform rescue nil
        expect(batch).to have_received(:notification_processed)
      end
    end

    context 'when response code is 201' do
      before do
        allow(batch).to receive(:mark_delivered)
        Rpush::Daemon.store = Rpush::Daemon::Store.const_get(Rpush.config.client.to_s.camelcase).new
      end

      it 'marks the notification as delivered' do
        delivery.perform
        expect(batch).to have_received(:mark_delivered).with(notification)
      end

      it_behaves_like 'process notification'
    end

    shared_examples 'retry delivery' do |options|
      let(:response_code) { options[:response_code] }

      shared_examples 'logs' do |log_options|
        let(:deliver_after) { log_options[:deliver_after] }

        let(:expected_log_message) do
          "[MyApp] Webpush endpoint responded with a #{response_code} error. Notification #{notification.id} will be retried after #{deliver_after} (retry 1)."
        end

        it 'logs that the notification will be retried' do
          delivery.perform
          expect(logger).to have_received(:info).with(expected_log_message)
        end
      end

      context 'when Retry-After header is present' do
        let(:response_header) { { 'retry-after' => 120 } }

        before do
          allow(delivery).to receive(:mark_retryable) do
            notification.deliver_after = now + 120.seconds
            notification.retries += 1
          end
        end

        it 'retry the notification' do
          delivery.perform
          expect(delivery).to have_received(:mark_retryable).with(notification, now + 120.seconds, nil)
        end

        it_behaves_like 'logs', deliver_after: '2020-10-13 00:02:00'
        it_behaves_like 'process notification'
      end

      context 'when Retry-After header is not present' do
        before do
          allow(delivery).to receive(:mark_retryable) do
            notification.deliver_after = now + 60.seconds
            notification.retries = 1
          end
        end

        it 'retry the notification no sooner than the minimum delay' do
          delivery.perform
          expect(delivery).to have_received(:mark_retryable).with(notification, now + 60.seconds, nil)
        end

        it_behaves_like 'logs', deliver_after: '2020-10-13 00:01:00'
        it_behaves_like 'process notification'
      end

      context 'when the exponential backoff exceeds the minimum delay' do
        before do
          notification.update!(retries: 6)
          allow(delivery).to receive(:mark_retryable) { |n, time| n.deliver_after = time }
        end

        it 'retry the notification after the exponential backoff' do
          delivery.perform
          expect(delivery).to have_received(:mark_retryable).with(notification, now + 128.seconds, nil)
        end
      end

      {
        'zero' => '0',
        'an HTTP-date in the past' => 'Wed, 21 Oct 2015 07:28:00 GMT'
      }.each do |description, value|
        context "when Retry-After header is #{description}" do
          let(:response_header) { { 'retry-after' => value } }

          before { allow(delivery).to receive(:mark_retryable) { |n, time| n.deliver_after = time } }

          it 'retry the notification no sooner than the minimum delay' do
            delivery.perform
            expect(delivery).to have_received(:mark_retryable).with(notification, now + 60.seconds, nil)
          end
        end
      end

      context 'when Retry-After header is far in the future' do
        let(:response_header) { { 'retry-after' => (30 * 24 * 60 * 60).to_s } }

        before { allow(delivery).to receive(:mark_retryable) { |n, time| n.deliver_after = time } }

        it 'retry the notification no later than the maximum delay' do
          delivery.perform
          expect(delivery).to have_received(:mark_retryable).with(notification, now + 1.day, nil)
        end
      end

      context 'when the notification has reached the retry limit' do
        let(:response_header) { { 'retry-after' => '0' } }

        before do
          notification.update!(retries: described_class::MAX_RETRIES)
          allow(delivery).to receive(:mark_retryable)
          allow(batch).to receive(:mark_failed)
        end

        it 'marks the notification as failed instead of retrying it' do
          delivery.perform
          expect(delivery).not_to have_received(:mark_retryable)
          expect(batch).to have_received(:mark_failed).with(notification, nil, "Notification failed to be delivered after #{described_class::MAX_RETRIES} retries.")
        end

        it_behaves_like 'process notification'
      end
    end

    it_behaves_like 'retry delivery', response_code: 429
    it_behaves_like 'retry delivery', response_code: 500
    it_behaves_like 'retry delivery', response_code: 502
    it_behaves_like 'retry delivery', response_code: 503
    it_behaves_like 'retry delivery', response_code: 504

    context 'when delivery failed' do
      let(:response_code) { 400 }
      let(:fail_message) { 'that was a bad request' }
      before do
        allow(response).to receive(:body) { fail_message }
        allow(batch).to receive(:mark_failed)
      end

      it 'marks the notification as failed' do
        expect { delivery.perform }.to raise_error(Rpush::DeliveryError)
        expected_message = "Unable to deliver notification #{notification.id}, " \
                           "received error 400 (Bad Request: #{fail_message})"
        expect(batch).to have_received(:mark_failed).with(notification, 400, expected_message)
      end

      it_behaves_like 'process notification'
    end

    context 'when SocketError raised' do
      before do
        allow(http).to receive(:request) { raise SocketError }
        allow(delivery).to receive(:mark_retryable)
      end

      it 'retry delivery no sooner than the minimum delay' do
        expect { delivery.perform }.to raise_error(SocketError)
        expect(delivery).to have_received(:mark_retryable).with(notification, now + 60.seconds, SocketError)
      end

      it_behaves_like 'process notification'
    end
  end
end
