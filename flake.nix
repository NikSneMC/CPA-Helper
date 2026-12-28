{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    systems.url = "github:nix-systems/default";
    flake-parts = {
      url = "github:hercules-ci/flake-parts";
      inputs.nixpkgs-lib.follows = "nixpkgs";
    };
  };

  outputs =
    inputs@{ flake-parts, ... }:
    flake-parts.lib.mkFlake { inherit inputs; } {
      systems = import inputs.systems;

      perSystem =
        { pkgs, ... }:
        {
          packages = rec {
            cpa-helper = pkgs.callPackage ./nix/package.nix { };
            default = cpa-helper;
          };
        };

      flake = {
        nixosModules = rec {
          cpa-helper = import ./nix/module.nix;
          default = cpa-helper;
        };

        overlays.default = final: prev: {
          cpa-helper = final.callPackage ./nix/package.nix { };
        };
      };
    };
}
