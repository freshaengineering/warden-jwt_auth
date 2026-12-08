# frozen_string_literal: true

require 'spec_helper'
require 'active_support'
require 'active_support/cache'
require 'timeout'

describe Warden::JWTAuth::JWKS do
  include_context 'configuration'

  let(:cache) { ActiveSupport::Cache::MemoryStore.new }
  let(:server) { Fixtures::JWKSServer.new(ok('old-key')) }

  def ok(*kids)
    Fixtures::JWKSServer.ok(*kids)
  end

  def decode(kid)
    Warden::JWTAuth::TokenDecoder.new.call(Fixtures::JWKSServer.token(kid))
  end

  def try_decode(kid)
    decode(kid)
  rescue JWT::DecodeError
    nil
  end

  def cached_kids
    cache.read(described_class::JWKS_CACHE_KEY)['keys'].map { |key| key['kid'] }
  end

  def at_clock(seconds)
    allow(Process).to receive(:clock_gettime).with(Process::CLOCK_MONOTONIC).and_return(seconds)
  end

  def logger
    described_class.logger
  end

  def wait_until_blocked(thread)
    Timeout.timeout(5) { Thread.pass until thread.status == 'sleep' }
  end

  before do
    stub_const('Rails', Struct.new(:cache).new(cache))
    allow(Faraday).to receive(:new).and_return(server.connection)
    allow(Process).to receive(:clock_gettime).and_call_original
    at_clock(1000.0)
    allow(logger).to receive_messages(info: nil, warn: nil, error: nil)
    Warden::JWTAuth.config.jwks_url = Fixtures::JWKSServer::URL
  end

  after { Warden::JWTAuth.config.jwks_url = nil }

  context 'when the JWKS holds two keys' do
    let(:server) { Fixtures::JWKSServer.new(ok('old-key', 'new-key')) }

    it 'accepts a token signed by the first key' do
      expect(decode('old-key')).to eq(Fixtures::JWKSServer::PAYLOAD)
    end

    it 'accepts a token signed by the second key' do
      expect(decode('new-key')).to eq(Fixtures::JWKSServer::PAYLOAD)
    end

    it 'downloads the JWKS once' do
      decode('old-key')
      decode('new-key')
      expect(server.downloads).to eq(1)
    end
  end

  context 'when a key is published after the JWKS was cached' do
    let(:server) { Fixtures::JWKSServer.new(ok('old-key'), ok('old-key', 'new-key')) }

    it 'downloads the JWKS again and accepts the new key' do
      expect(decode('new-key')).to eq(Fixtures::JWKSServer::PAYLOAD)
    end

    it 'stores the new JWKS in the cache for other processes' do
      decode('new-key')
      expect(cached_kids).to eq(%w[old-key new-key])
    end

    it 'logs the download' do
      decode('new-key')
      expect(logger).to have_received(:info)
        .with('JWKS downloaded', trigger: 'unknown_kid', kids: %w[old-key new-key])
    end
  end

  context 'when tokens carry made-up kids' do
    it 'rejects them' do
      expect { decode('made-up') }.to raise_error(JWT::DecodeError, /Could not find public key/)
    end

    it 'downloads the JWKS at most once per interval' do
      3.times { try_decode('made-up') }
      expect(server.downloads).to eq(2)
    end

    it 'does not download again before the interval has passed' do
      try_decode('made-up')
      at_clock(1000.0 + described_class::REFETCH_INTERVAL - 1)
      try_decode('made-up')
      expect(server.downloads).to eq(2)
    end

    it 'downloads again once the interval has passed' do
      try_decode('made-up')
      at_clock(1000.0 + described_class::REFETCH_INTERVAL)
      try_decode('made-up')
      expect(server.downloads).to eq(3)
    end

    it 'logs a kid rejected after a download' do
      try_decode('made-up')
      expect(logger).to have_received(:warn).with('JWT kid not in JWKS', kid: 'made-up', jwks_downloaded: true)
    end

    it 'logs a rejected kid only when it caused a download' do
      3.times { try_decode('made-up') }
      expect(logger).to have_received(:warn).once
    end

    it 'cuts a long kid in the log' do
      try_decode('x' * 500)
      expect(logger).to have_received(:warn).with('JWT kid not in JWKS', kid: 'x' * 100, jwks_downloaded: true)
    end
  end

  context 'when the download fails' do
    {
      'returns 500' => [[500, {}, 'oops'], 'bad_status'],
      'times out' => [-> { raise Faraday::TimeoutError }, 'http_error'],
      'cannot connect' => [-> { raise Faraday::ConnectionFailed, 'refused' }, 'http_error'],
      'returns invalid JSON' => [[200, {}, '<html>'], 'invalid_json'],
      'returns no keys' => [[200, {}, '{"keys":[]}'], 'no_keys'],
      'returns keys that are not objects' => [[200, {}, '{"keys":[1]}'], 'no_keys']
    }.each do |failure, (response, reason)|
      context "because it #{failure}" do
        let(:server) { Fixtures::JWKSServer.new(ok('old-key'), response) }

        before { try_decode('made-up') }

        it 'keeps accepting known keys' do
          expect(decode('old-key')).to eq(Fixtures::JWKSServer::PAYLOAD)
        end

        it 'keeps the cached JWKS' do
          expect(cached_kids).to eq(['old-key'])
        end

        it 'logs the failure' do
          expect(logger).to have_received(:error)
            .with('JWKS download failed', hash_including(trigger: 'unknown_kid', reason: reason), anything)
        end

        it 'counts against the download limit' do
          try_decode('made-up')
          expect(server.downloads).to eq(2)
        end
      end
    end
  end

  context 'when a download is running' do
    let(:slow) { Fixtures::SlowResponse.new(ok('old-key', 'new-key')) }
    let(:server) { Fixtures::JWKSServer.new(ok('old-key'), slow) }
    let(:refetch) { Thread.new { decode('new-key') } }

    before do
      refetch
      slow.wait_until_started
    end

    after do
      slow.release
      refetch.join(5)
    end

    it 'accepts known keys without waiting for it' do
      expect(decode('old-key')).to eq(Fixtures::JWKSServer::PAYLOAD)
    end

    it 'makes another request with the new kid wait for it' do
      waiting = Thread.new { decode('new-key') }
      wait_until_blocked(waiting)
      slow.release
      expect(waiting.value).to eq(Fixtures::JWKSServer::PAYLOAD)
    end

    it 'accepts the new key once it ends' do
      slow.release
      expect(refetch.value).to eq(Fixtures::JWKSServer::PAYLOAD)
    end
  end

  describe '#loader' do
    it 'returns the cached JWKS with symbol keys' do
      expect(Warden::JWTAuth.jwks.loader[:keys].map { |key| key[:kid] }).to eq(['old-key'])
    end

    it 'downloads only on a cache miss without invalidate' do
      3.times { Warden::JWTAuth.jwks.loader }
      expect(server.downloads).to eq(1)
    end
  end
end
