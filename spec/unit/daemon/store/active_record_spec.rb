require 'unit_spec_helper'

describe Rpush::Daemon::Store::ActiveRecord do
  it_behaves_like 'Rpush::Daemon::Store'

  let(:app) { Rpush::Client::ActiveRecord::Apns::App.create!(name: 'my_app', environment: 'development', certificate: TEST_CERT) }
  let(:notification) { Rpush::Client::ActiveRecord::Apns::Notification.create!(device_token: "a" * 64, app: app) }
  let(:store) { Rpush::Daemon::Store::ActiveRecord.new }
  let(:time) { Time.now.utc }
  let(:logger) { double(Rpush::Logger, error: nil, internal_logger: nil) }

  before do
    allow(Rpush).to receive_messages(logger: logger)
    allow(Time).to receive_messages(now: time)
  end

  it 'can release a connection' do
    expect(ActiveRecord::Base.connection).to receive(:close)
    store.release_connection
  end

  it 'logs errors raised when trying to release the connection' do
    e = StandardError.new
    allow(ActiveRecord::Base.connection).to receive(:close).and_raise(e)
    expect(Rpush.logger).to receive(:error).with(e)
    store.release_connection
  end

  describe 'update_app' do
    let(:log) { StringIO.new }

    after { ActiveRecord::Base.logger = nil }

    [
      ['an ActiveSupport::Logger', ->(io) { ActiveSupport::Logger.new(io) }],
      ['a plain ::Logger', ->(io) { ::Logger.new(io) }]
    ].each do |description, build_logger|
      it "does not write the app's access token to #{description} at debug level" do
        internal_logger = build_logger.call(log)
        internal_logger.level = ::Logger::DEBUG
        allow(logger).to receive_messages(internal_logger: internal_logger)
        store.reopen_log
        wns_app = Rpush::Client::ActiveRecord::Wns::App.create!(name: 'wns_app', client_id: 'placeholder-id', client_secret: 'placeholder-secret')
        wns_app.access_token = 'placeholder-access-token'
        store.update_app(wns_app)
        expect(wns_app.reload.access_token).to eq('placeholder-access-token')
        expect(log.string).not_to include('placeholder-access-token')
      end
    end

    it 'still logs other SQL to a plain ::Logger at debug level' do
      internal_logger = ::Logger.new(log)
      internal_logger.level = ::Logger::DEBUG
      allow(logger).to receive_messages(internal_logger: internal_logger)
      store.reopen_log
      Rpush::Client::ActiveRecord::App.count
      expect(log.string).to include('COUNT')
    end
  end

  describe 'deliverable_notifications' do
    it 'checks for new notifications with the ability to reconnect the database' do
      expect(store).to receive(:with_database_reconnect_and_retry)
      store.deliverable_notifications(Rpush.config.batch_size)
    end

    it 'loads notifications in batches' do
      Rpush.config.batch_size = 5000
      relation = double.as_null_object
      expect(relation).to receive(:limit).with(5000)
      allow(relation).to receive_messages(pluck: [])
      allow(store).to receive_messages(ready_for_delivery: relation)
      store.deliverable_notifications(Rpush.config.batch_size)
    end

    it 'loads an undelivered notification without deliver_after set' do
      notification.update!(delivered: false, deliver_after: nil)
      expect(store.deliverable_notifications(Rpush.config.batch_size)).to eq [notification]
    end

    it 'loads an notification with a deliver_after time in the past' do
      notification.update!(delivered: false, deliver_after: 1.hour.ago)
      expect(store.deliverable_notifications(Rpush.config.batch_size)).to eq [notification]
    end

    it 'does not load an notification with a deliver_after time in the future' do
      notification.update!(delivered: false, deliver_after: 1.hour.from_now)
      expect(store.deliverable_notifications(Rpush.config.batch_size)).to be_empty
    end

    it 'does not load a previously delivered notification' do
      notification.update!(delivered: true, delivered_at: time)
      expect(store.deliverable_notifications(Rpush.config.batch_size)).to be_empty
    end

    it "does not enqueue a notification that has previously failed delivery" do
      notification.update!(delivered: false, failed: true)
      expect(store.deliverable_notifications(Rpush.config.batch_size)).to be_empty
    end
  end

  describe "#adapter_name" do
    it "should return the adapter name" do
      adapter = ENV["ADAPTER"] || "postgresql"
      expect(store.adapter_name).to eq(adapter)
    end
  end
end if active_record?
