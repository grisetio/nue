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
      nue = pkgs.rustPlatform.buildRustPackage {
        pname = "nue";
        version = "0.1.0";
        src = lib.fileset.toSource {
          root = ./.;
          fileset = lib.fileset.unions [
            ./Cargo.toml
            ./Cargo.lock
            ./crates
          ];
        };
        cargoLock.lockFile = ./Cargo.lock;
        meta = {
          description = "Elastic personal compute pool for coding agents and local inference";
          mainProgram = "nue";
        };
      };
    in {
      inherit nue;
      default = nue;
    });

    devShells = forAllSystems (pkgs: {
      default = pkgs.mkShell {
        packages = with pkgs; [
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
        ];
      };
    });

    checks = forAllSystems (pkgs: {
      package = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
    });

    formatter = forAllSystems (pkgs: pkgs.alejandra);
  };
}
