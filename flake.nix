{
  description = "Elastic personal compute pool uniting macOS and Linux GPU hosts for coding agents and local inference";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = {
    self,
    nixpkgs,
  }: let
    inherit (nixpkgs) lib;
    systems = ["x86_64-linux" "aarch64-linux" "aarch64-darwin"];
    forAllSystems = f: lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
  in {
    packages = forAllSystems (pkgs: let
      src = lib.fileset.toSource {
        root = ./.;
        fileset = lib.fileset.unions [
          ./Cargo.toml
          ./Cargo.lock
          ./config
          ./crates
          ./image
        ];
      };
      meta = {
        description = "Elastic personal compute pool for coding agents and local inference";
        mainProgram = "nue";
      };
      nue = pkgs.rustPlatform.buildRustPackage {
        pname = "nue";
        version = "0.1.0";
        inherit src meta;
        cargoLock.lockFile = ./Cargo.lock;
        nativeBuildInputs = [pkgs.pkg-config];
        buildInputs = [pkgs.zstd];
      };
    in
      {
        inherit nue;
        default = nue;
      }
      // lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
        nue-static = pkgs.pkgsStatic.rustPlatform.buildRustPackage {
          pname = "nue";
          version = "0.1.0";
          inherit src meta;
          cargoLock.lockFile = ./Cargo.lock;
          nativeBuildInputs = [pkgs.buildPackages.pkg-config];
          buildInputs = [pkgs.pkgsStatic.zstd];
          doCheck = false;
        };
      });

    devShells = forAllSystems (pkgs: {
      default = pkgs.mkShell {
        packages = with pkgs;
          [
            actionlint
            alejandra
            cargo
            clippy
            deadnix
            just
            python3
            ruff
            rustc
            rustfmt
            shellcheck
            shfmt
          ]
          ++ lib.optionals stdenv.hostPlatform.isLinux [mkosi];
      };
    });

    checks = forAllSystems (pkgs: let
      parsedToml = name: path: pkgs.writeText "${name}.json" (builtins.toJSON (lib.importTOML path));
    in {
      package = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
      manifest-toml = parsedToml "wild-vm" ./image/wild-vm.toml;
      host-linux-toml = parsedToml "host-linux" ./config/host-linux.toml;
      host-darwin-toml = parsedToml "host-darwin" ./config/host-darwin.toml;
    });

    formatter = forAllSystems (pkgs: pkgs.alejandra);
  };
}
