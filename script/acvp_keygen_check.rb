#!/usr/bin/env ruby
# frozen_string_literal: true

require "json"
require "optparse"
require "pq_crypto"

expected_total = nil
OptionParser.new do |opts|
  opts.on("--expect-total N", Integer, "Require exactly N test cases") { |n| expected_total = n }
end.parse!

abort "usage: #{$PROGRAM_NAME} ACVP_JSON_ROOT --expect-total N" unless ARGV.size == 1 && expected_total && expected_total.positive?

sets = {
  "ML-KEM-keyGen-FIPS203" => {
    "ML-KEM-512" => :ml_kem_512,
    "ML-KEM-768" => :ml_kem_768,
    "ML-KEM-1024" => :ml_kem_1024
  },
  "ML-DSA-keyGen-FIPS204" => {
    "ML-DSA-44" => :ml_dsa_44,
    "ML-DSA-65" => :ml_dsa_65,
    "ML-DSA-87" => :ml_dsa_87
  }
}

def decode_hex(value, label)
  abort "missing or invalid #{label}" unless value.is_a?(String) && value.match?(/\A(?:[0-9a-fA-F]{2})+\z/)
  [value].pack("H*").b
end

total = 0
counts = Hash.new(0)

sets.each do |directory, algorithms|
  path = File.join(ARGV.fetch(0), directory)
  prompt = JSON.parse(File.read(File.join(path, "prompt.json")))
  expected = JSON.parse(File.read(File.join(path, "expectedResults.json")))
  abort "algorithm mismatch in #{directory}" unless prompt.fetch("algorithm") == expected.fetch("algorithm")

  results = {}
  expected.fetch("testGroups").each do |group|
    group.fetch("tests").each do |test|
      id = [group.fetch("tgId"), test.fetch("tcId")]
      abort "duplicate expected result #{directory} #{id.inspect}" if results.key?(id)
      results[id] = test
    end
  end

  seen = {}
  prompt.fetch("testGroups").each do |group|
    parameter_set = group.fetch("parameterSet")
    algorithm = algorithms.fetch(parameter_set) { abort "unknown parameter set #{parameter_set}" }
    group.fetch("tests").each do |test|
      id = [group.fetch("tgId"), test.fetch("tcId")]
      abort "duplicate prompt #{directory} #{id.inspect}" if seen.key?(id)
      seen[id] = true
      result = results.fetch(id) { abort "missing expected result #{directory} #{id.inspect}" }

      if directory.start_with?("ML-KEM")
        seed = decode_hex(test.fetch("d"), "d") + decode_hex(test.fetch("z"), "z")
        public_key, secret_key = PQCrypto::Testing.ml_kem_keypair_from_seed(seed, algorithm: algorithm)
        expected_public = decode_hex(result.fetch("ek"), "ek")
        expected_secret = decode_hex(result.fetch("dk"), "dk")
      else
        seed = decode_hex(test.fetch("seed"), "seed")
        public_key, secret_key = PQCrypto::Testing.ml_dsa_keypair_from_seed(seed, algorithm: algorithm)
        expected_public = decode_hex(result.fetch("pk"), "pk")
        expected_secret = decode_hex(result.fetch("sk"), "sk")
      end

      abort "public key mismatch #{directory} #{id.inspect}" unless public_key == expected_public
      abort "secret key mismatch #{directory} #{id.inspect}" unless secret_key == expected_secret
      counts[parameter_set] += 1
      total += 1
    end
  end
  abort "unmatched expected results in #{directory}" unless seen.keys.sort == results.keys.sort
end

sets.each_value do |algorithms|
  algorithms.each_key { |name| abort "no cases for #{name}" if counts[name].zero? }
end
abort "expected #{expected_total} cases, found #{total}" unless total == expected_total

puts "NIST ACVP keyGen: #{total} cases passed (#{counts.map { |name, n| "#{name}=#{n}" }.join(', ')})"
