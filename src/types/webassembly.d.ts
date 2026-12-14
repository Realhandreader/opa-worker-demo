// Compatibility shim for OPA Wasm SDK.
// Cloudflare Workers only supports instantiation of precompiled Wasm modules.
declare namespace WebAssembly {
  interface WebAssemblyInstantiatedSource {
    module: Module;
    instance: Instance;
  }
}