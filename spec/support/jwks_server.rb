# frozen_string_literal: true

require 'faraday'
require 'json'
require 'timeout'

module Fixtures
  # Serves a JWKS through Faraday's test adapter and counts the downloads.
  # Each download takes the next response; the last one repeats.
  class JWKSServer
    URL = 'https://auth-keys.example.com/jwks.json'
    PAYLOAD = { 'sub' => '1', 'jti' => '123' }.freeze
    KEYS = Hash.new { |keys, kid| keys[kid] = JWT::JWK.new(OpenSSL::PKey::RSA.new(2048), kid: kid) }

    attr_reader :downloads, :connection

    def self.ok(*kids)
      keys = kids.map { |kid| KEYS[kid].export.merge(alg: 'RS256', use: 'sig') }
      [200, {}, { keys: keys }.to_json]
    end

    def self.token(kid)
      JWT.encode(PAYLOAD, KEYS[kid].signing_key, 'RS256', kid: kid)
    end

    def initialize(*responses)
      @downloads = 0
      stubs = Faraday::Adapter::Test::Stubs.new
      stubs.get(URL) { serve(responses) }
      @connection = Faraday.new { |builder| builder.adapter(:test, stubs) }
    end

    private

    def serve(responses)
      @downloads += 1
      response = responses.length > 1 ? responses.shift : responses.first
      response.respond_to?(:call) ? response.call : response
    end
  end

  # A JWKS response that waits until the test releases it.
  class SlowResponse
    def initialize(response)
      @response = response
      @started = Queue.new
      @released = Queue.new
    end

    def call
      @started << true
      @released.pop
      @response
    end

    def wait_until_started
      Timeout.timeout(5) { @started.pop }
    end

    def release
      @released << true
    end
  end
end
