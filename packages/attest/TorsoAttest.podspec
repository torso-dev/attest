require 'json'

package = JSON.parse(File.read(File.join(__dir__, 'package.json')))

Pod::Spec.new do |s|
  s.name           = 'TorsoAttest'
  s.version        = package['version']
  s.summary        = package['description']
  s.description    = package['description']
  s.license        = package['license']
  s.authors        = package['author']
  s.homepage       = package['homepage']
  s.platforms      = { :ios => '15.1' }
  s.swift_version  = '5.9'
  s.source         = { git: 'https://github.com/torso-dev/attest.git', tag: s.version.to_s }

  s.pod_target_xcconfig = {
    'DEFINES_MODULE' => 'YES',
  }

  # `RCTTorsoAttest.mm` is the Turbo Module (codegen spec `NativeTorsoAttestSpec`, from
  # src/native/NativeTorsoAttest.ts) and calls `TorsoAttestBridge.swift`, which uses App Attest.
  s.source_files = 'ios/*.{mm,swift}'
  s.frameworks = 'DeviceCheck', 'CryptoKit'

  # React Native's dependencies for a Turbo Module, codegen output included.
  install_modules_dependencies(s)
end
