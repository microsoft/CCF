Update QuickJS to upstream commit `1febd3c32a91a246a452428b33020a4a5ebc2c21`, with fixes since commit `e585640ffa2cf88ce7c2d587583c6fe15928ec2f`.
Compiling a function which exceeds the QuickJS limits on the number of arguments or variables now throws a `SyntaxError` rather than an `InternalError`.
Previously compiled JavaScript bytecode is ignored until the [bytecode cache is refreshed](doc/build_apps/js_app_bundle.rst#bytecode-cache).
