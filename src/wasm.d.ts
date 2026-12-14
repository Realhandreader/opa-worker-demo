// opa-wasm references this standard type missing from workerd declarations.
declare namespace WebAssembly {
  interface WebAssemblyInstantiatedSource {
    instance: Instance;
    module: Module;
  }
}
