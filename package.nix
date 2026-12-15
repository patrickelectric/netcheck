{
  lib,
  rustPlatform,
}:

let
  cargofile = lib.fromTOML (builtins.readFile ./Cargo.toml);
in

rustPlatform.buildRustPackage {
  pname = "netcheck";
  inherit (cargofile.package) version;

  strictDeps = true;
  __structuredAttrs = true;

  src = lib.fileset.toSource {
    root = ./.;
    fileset = lib.fileset.intersection (lib.fileset.unions [
      ./src
      ./Cargo.toml
      ./Cargo.lock
    ]) (lib.fileset.gitTracked ./.);
  };

  cargoLock.lockFile = ./Cargo.lock;

  doCheck = false;

  meta = {
    mainProgram = "netcheck";
    description = "Terminal tool to diagnose internet speed and quality";
    homepage = "https://github.com/patrickelectric/netcheck";
    license = lib.licenses.mit;
  };
}
