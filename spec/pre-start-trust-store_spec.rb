require 'spec_helper'
require 'yaml'
require 'erb'
require 'bosh/template/evaluation_context'
require 'tmpdir'
require 'open3'

describe 'uaa pre-start trust store build' do
  let(:cert) { "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n" }

  def build_trust_store_with(os_certs)
    manifest = generate_cf_manifest('spec/input/all-properties-set.yml')
    erb = File.read(File.join(File.dirname(__FILE__), '../jobs/uaa/templates/bin/pre-start.erb'))
    binding = Bosh::Template::EvaluationContext.new(manifest, nil).get_binding
    script = ERB.new(erb).result(binding)
    function = script[/^function build_trust_store_file \{.*?^\}$/m]
    Dir.mktmpdir do |dir|
      File.write("#{dir}/os.crt", os_certs)
      File.write("#{dir}/uaa.crt", '')
      File.write("#{dir}/ldap.crt", '')
      harness = <<~BASH
        set -euo pipefail
        log() { :; }
        insert_cert() { grep -q -- '-----BEGIN CERTIFICATE-----' <<<"$1" || { echo "not a certificate: $2" >&2; exit 1; }; echo "$2" >> #{dir}/imported; }
        insert_ldap_certs() { :; }
        PERSISTENT_CERTS_DIR=#{dir}/cache; TRUST_STORE_FILE=#{dir}/cache/cacerts
        UAA_CA_CERTS_FILE=#{dir}/uaa.crt; OS_CERTS_FILE=#{dir}/os.crt; LDAP_CERTS_FILE=#{dir}/ldap.crt
        chmod() { :; }
        #{function}
        build_trust_store_file
      BASH
      _out, err, status = Open3.capture3('bash', stdin_data: harness)
      imported = File.exist?("#{dir}/imported") ? File.readlines("#{dir}/imported").size : 0
      [status, err, imported]
    end
  end

  it 'imports each certificate from a well-formed bundle' do
    status, err, imported = build_trust_store_with(cert + cert)
    expect(status).to be_success, err
    expect(imported).to eq(2)
  end

  it 'ignores blank trailing content after the last certificate' do
    status, err, imported = build_trust_store_with(cert + cert + "\n")
    expect(status).to be_success, err
    expect(imported).to eq(2)
  end
end
