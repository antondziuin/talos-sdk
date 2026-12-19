# frozen_string_literal: true

require "fiddle/import"
require "pathname"

module Talos
  class Result
    attr_reader :fields
    def initialize(fields)
      @fields = fields.freeze
    end
    def ok? = fields.fetch("error").empty?
    def flag?(name) = ok? && fields[name] == "true"
    def valid? = flag?("valid")
  end

  class Client
    FIELDS = %w[error status code decision valid offline activated features expires
                grace_until version sequence mandatory available targets downloaded sha256].freeze

    def initialize(url, token, anchor, version, dir = "", library: ENV.fetch("TALOS_LIBRARY"))
      raise ArgumentError, "Expected absolute library path" unless Pathname.new(library).absolute? && File.file?(library)

      @config = [url, token, anchor, version, dir]
      @lib = Module.new do
        extend Fiddle::Importer
        dlload library
        extern "void* talos_call_v1(const char*,const char*,const char*,const char*,const char*,const char*,const char*,const char*)"
        extern "const char* talos_read_v1(const void*,const char*)"
        extern "void talos_free_v1(void*)"
      end
    end

    def status = call("status")
    def activate(key) = call("activate", key)
    def validate = call("validate")
    def heartbeat = call("heartbeat")
    def deactivate = call("deactivate")
    def check(public_app: false) = call(public_app ? "public_check" : "check")
    def download(path, target, public_app: false)
      call(public_app ? "public_download" : "download", path, target)
    end

    private

    def call(op, arg = "", target = "")
      values = [op, *@config, arg, target].map { |s| s.encode("UTF-8") }
      raise ArgumentError, "embedded NUL" if values.any? { |s| s.include?("\0") }
      p = @lib.talos_call_v1(*values)
      raise "no native result" if p.null?
      begin
        Result.new(FIELDS.to_h { |k| [k, @lib.talos_read_v1(p, k).to_s.force_encoding("UTF-8").freeze] })
      ensure
        @lib.talos_free_v1(p)
      end
    end
  end
end
