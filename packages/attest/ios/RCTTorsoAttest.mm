// No header: the pod's umbrella header would carry the codegen header, which is C++, into the
// Swift half's module, and Swift can't import it. `codegenConfig.ios.modulesProvider` in
// package.json finds this class by name.
#import <TorsoAttestSpec/TorsoAttestSpec.h>

// The Swift half of this pod. Its header is named after the pod's module.
#if __has_include(<TorsoAttest/TorsoAttest-Swift.h>)
#import <TorsoAttest/TorsoAttest-Swift.h>
#else
#import "TorsoAttest-Swift.h"
#endif

/// The `TorsoAttest` Turbo Module (src/native/NativeTorsoAttest.ts). The App Attest work is Swift
/// (`TorsoAttestBridge`); rejections carry its stable code (`unsupported`, `key_invalid`,
/// `failed`).
@interface RCTTorsoAttest : NSObject <NativeTorsoAttestSpec>
@end

@implementation RCTTorsoAttest {
  TorsoAttestBridge *_bridge;
}

RCT_EXPORT_MODULE(TorsoAttest)

+ (BOOL)requiresMainQueueSetup
{
  return NO;
}

- (instancetype)init
{
  if (self = [super init]) {
    _bridge = [TorsoAttestBridge new];
  }
  return self;
}

- (std::shared_ptr<facebook::react::TurboModule>)getTurboModule:
    (const facebook::react::ObjCTurboModule::InitParams &)params
{
  return std::make_shared<facebook::react::NativeTorsoAttestSpecJSI>(params);
}

static void rejectWith(RCTPromiseRejectBlock reject, NSError *error)
{
  NSString *code = error.userInfo[[TorsoAttestBridge codeKey]];
  reject(code ?: @"failed", error.localizedDescription ?: @"attestation failed", error);
}

- (void)unsupportedReason:(RCTPromiseResolveBlock)resolve reject:(RCTPromiseRejectBlock)reject
{
  resolve([_bridge unsupportedReason]);
}

- (void)attest:(NSString *)scope
     challenge:(NSString *)challenge
       resolve:(RCTPromiseResolveBlock)resolve
        reject:(RCTPromiseRejectBlock)reject
{
  [_bridge attest:scope
        challenge:challenge
       completion:^(NSDictionary<NSString *, NSString *> *result, NSError *error) {
         if (result == nil) {
           rejectWith(reject, error);
         } else {
           resolve(result);
         }
       }];
}

- (void)sign:(NSString *)scope
       keyId:(NSString *)keyId
        data:(NSString *)data
     resolve:(RCTPromiseResolveBlock)resolve
      reject:(RCTPromiseRejectBlock)reject
{
  [_bridge sign:scope
          keyId:keyId
           data:data
     completion:^(NSString *assertion, NSError *error) {
       if (assertion == nil) {
         rejectWith(reject, error);
       } else {
         resolve(assertion);
       }
     }];
}

- (void)storedKeyId:(NSString *)scope
            resolve:(RCTPromiseResolveBlock)resolve
             reject:(RCTPromiseRejectBlock)reject
{
  resolve([_bridge storedKeyId:scope]);
}

- (void)deleteKey:(NSString *)scope
          resolve:(RCTPromiseResolveBlock)resolve
           reject:(RCTPromiseRejectBlock)reject
{
  [_bridge deleteKey:scope];
  resolve(nil);
}

@end
