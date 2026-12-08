# frozen_string_literal: true

require 'active_support/core_ext/hash/keys'
require 'faraday'
require 'json'
require 'semantic_logger'

module Warden
  module JWTAuth
    # JWKS fetcher class.
    #
    # Keeps the key set in a Rails cache key. On an unknown `kid` it downloads
    # it again, at most once per REFETCH_INTERVAL per process.
    class JWKS
      include SemanticLogger::Loggable

      JWKS_CACHE_KEY = 'auth/jwks-json'
      REFETCH_INTERVAL = 60 # seconds
      OPEN_TIMEOUT = 2 # seconds
      READ_TIMEOUT = 5 # seconds
      MAX_LOGGED_KID_LENGTH = 100

      def initialize(url)
        @jwks_url = url
        @refetch_mutex = Mutex.new
        @last_refetch_at = nil
      end

      # Pass as `jwks: jwks.method(:loader)` so ruby-jwt can ask for a refetch.
      def loader(options = {})
        jwks = options[:invalidate] ? refetch(options[:kid]) : cached
        jwks&.deep_symbolize_keys || {}
      end

      def algo(key_index = 0)
        loader[:keys][key_index][:alg]
      end

      private

      def cached
        Rails.cache.fetch(JWKS_CACHE_KEY, skip_nil: true) do
          fetch_jwks(trigger: 'cache_miss')
        end
      end

      # Known keys never reach here, so a slow or failed download cannot
      # reject them.
      def refetch(kid)
        downloaded = fetch_jwks(trigger: 'unknown_kid') if claim_refetch_slot
        Rails.cache.write(JWKS_CACHE_KEY, downloaded) if downloaded
        jwks = downloaded || cached
        log_unknown_kid(kid, jwks_downloaded: !downloaded.nil?) unless kid_in?(jwks, kid)
        jwks
      end

      # Counts failed downloads too, so made-up kids cannot cause a download
      # per request.
      def claim_refetch_slot
        now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        @refetch_mutex.synchronize do
          return false if @last_refetch_at && now - @last_refetch_at < REFETCH_INTERVAL

          @last_refetch_at = now
        end
        true
      end

      def fetch_jwks(trigger:)
        jwks = parse(http.get(@jwks_url), trigger)
        logger.info('JWKS downloaded', trigger: trigger, kids: kids(jwks)) if jwks
        jwks
      rescue Faraday::Error => e
        download_failed(trigger, 'http_error', exception: e)
      end

      # Only a set with keys may replace the cached one.
      def parse(response, trigger)
        return download_failed(trigger, 'bad_status', status: response.status) unless response.status == 200

        jwks = JSON.parse(response.body.to_s)
        valid?(jwks) ? jwks : download_failed(trigger, 'no_keys')
      rescue JSON::ParserError => e
        download_failed(trigger, 'invalid_json', exception: e)
      end

      def valid?(jwks)
        jwks.is_a?(Hash) && jwks['keys'].is_a?(Array) && !jwks['keys'].empty?
      end

      def download_failed(trigger, reason, status: nil, exception: nil)
        logger.error('JWKS download failed', { trigger: trigger, reason: reason, status: status }.compact, exception)
        nil
      end

      def http
        Faraday.new(request: { open_timeout: OPEN_TIMEOUT, timeout: READ_TIMEOUT })
      end

      # Cached and downloaded sets have string keys.
      def kids(jwks)
        Array(jwks && jwks['keys']).map { |key| key['kid'] }
      end

      def kid_in?(jwks, kid)
        kids(jwks).include?(kid)
      end

      def log_unknown_kid(kid, jwks_downloaded:)
        logger.warn('JWT kid not in JWKS', kid: kid.to_s[0, MAX_LOGGED_KID_LENGTH], jwks_downloaded: jwks_downloaded)
      end
    end
  end
end
