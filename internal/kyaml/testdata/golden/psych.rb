# The reference parser of the golden files. It keeps integers exact.
#   ruby psych.rb FILE.yaml > FILE.json
require "json"
require "yaml"
puts JSON.pretty_generate(YAML.load(File.read(ARGV.fetch(0), encoding: "UTF-8")))
