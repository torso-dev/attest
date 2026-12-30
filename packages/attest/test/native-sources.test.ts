// The native halves can't be compiled here (no Xcode or Gradle in the test run), so these checks
// keep them in step with the codegen spec they implement.
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";

import { describe, expect, it } from "vitest";

const pkg = resolve(import.meta.dirname, "..");
const read = (path: string) => readFileSync(join(pkg, path), "utf8");
const kotlin = "android/src/main/java/dev/torso/attest/TorsoAttestModule.kt";

/** The codegen `Spec`'s methods and their parameter names. */
function specMethods(): Array<{ name: string; params: string[] }> {
  const spec = read("src/native/NativeTorsoAttest.ts");
  const body = /export interface Spec extends TurboModule \{([\s\S]*?)\n\}/.exec(spec)?.[1];
  expect(body).toBeDefined();
  return [...body!.matchAll(/^  (\w+)\(([^)]*)\)/gm)].map((m) => ({
    name: m[1]!,
    params: m[2]!
      .split(",")
      .map((p) => p.trim().split(":")[0]!.trim())
      .filter(Boolean),
  }));
}

describe("native sources", () => {
  it("names the Turbo Module and its codegen library the same everywhere", () => {
    const { codegenConfig } = JSON.parse(read("package.json"));
    expect(codegenConfig.name).toBe("TorsoAttestSpec");
    expect(codegenConfig.jsSrcsDir).toBe("src/native");
    expect(codegenConfig.ios.modulesProvider).toEqual({ TorsoAttest: "RCTTorsoAttest" });
    expect(codegenConfig.android.javaPackageName).toBe("dev.torso.attest");
    expect(read("src/native/NativeTorsoAttest.ts")).toContain(
      'TurboModuleRegistry.get<Spec>("TorsoAttest")',
    );

    const objc = read("ios/RCTTorsoAttest.mm");
    expect(objc).toContain("#import <TorsoAttestSpec/TorsoAttestSpec.h>");
    expect(objc).toContain("RCT_EXPORT_MODULE(TorsoAttest)");
    expect(objc).toContain("<TorsoAttest/TorsoAttest-Swift.h>");
    const podspec = read("TorsoAttest.podspec");
    expect(podspec).toContain("s.name           = 'TorsoAttest'");
    expect(podspec).toContain("install_modules_dependencies(s)");

    const gradle = read("android/build.gradle");
    expect(gradle).toContain('libraryName = "TorsoAttestSpec"');
    expect(gradle).toContain('codegenJavaPackageName = "dev.torso.attest"');
    expect(read(kotlin)).toContain("NativeTorsoAttestSpec(reactContext)");
  });

  it("implements every spec method on both platforms", () => {
    const objc = read("ios/RCTTorsoAttest.mm");
    const kt = read(kotlin);
    for (const { name, params } of specMethods()) {
      // Objective-C: `- (void)name:(T)first second:(T)second ... resolve:... reject:...`, or
      // `- (void)name:(RCTPromiseResolveBlock)resolve reject:` without parameters.
      const labels = params
        .slice(1)
        .map((p) => `\\s+${p}:\\(`)
        .join("[^;{]*?");
      const selector = new RegExp(`- \\(void\\)${name}:\\([^)]*\\)\\w+${labels}[\\s\\S]*?reject:`);
      expect(objc, `${name} in RCTTorsoAttest.mm`).toMatch(selector);
      const signature = [...params.map((p) => `${p}: String`), "promise: Promise"].join(", ");
      expect(kt, `${name} in TorsoAttestModule.kt`).toContain(`override fun ${name}(${signature})`);
    }
  });

  it("signs the same Android assertion message the verifier checks", () => {
    const domain = /DOMAIN = "([^"]+)"/.exec(
      read("android/src/main/java/dev/torso/attest/AttestKeys.kt"),
    );
    const rust = /ANDROID_ASSERTION_DOMAIN: &\[u8; 32\] = b"([^"]+)"/.exec(
      readFileSync(join(pkg, "../../crates/attest/src/android.rs"), "utf8"),
    );
    expect(domain?.[1]).toBe(rust?.[1]);
  });
});
