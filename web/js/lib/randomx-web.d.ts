// tsconfig.json points @randomx-web at the browser build of randomx.js, which
// has no declarations next to it. It exports the same API as the package's
// main entry, whose declarations ship with the package.
declare module "@randomx-web" {
  export * from "randomx.js";
}
