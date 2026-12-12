require "yaml"
require "./spec_helper"

describe OIDC do
  it "has the version of shard.yml" do
    shard = YAML.parse(File.read("#{__DIR__}/../shard.yml"))
    OIDC::VERSION.should eq shard["version"].as_s
  end
end
