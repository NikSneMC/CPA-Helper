{
  lib,
  buildGoModule,
  buildNpmPackage,
}:

let
  version = lib.strings.trim (builtins.readFile ../VERSION);

  frontend = buildNpmPackage {
    pname = "cpa-helper-frontend";
    inherit version;

    src = lib.fileset.toSource {
      root = ../.;
      fileset = lib.fileset.unions [
        ../VERSION
        ../frontend
      ];
    };

    sourceRoot = "source/frontend";

    npmDepsHash = "sha256-Qd4OmMntiYmf190xdgJAOBcLu1XEq1qngLPJyFRm6QI=";

    npmFlags = [ "--prefer-offline" ];

    installPhase = ''
      runHook preInstall
      cp -r dist $out
      runHook postInstall
    '';
  };
in
buildGoModule {
  pname = "cpa-helper";
  inherit version;

  src = ../backend;

  vendorHash = "sha256-c7FnmUKSz1xLy9y9Fj0ILhd3yQqGuFobkBBnwmaxh3k=";

  subPackages = [ "cmd/cpa-helper" ];

  env.CGO_ENABLED = 0;

  ldflags = [
    "-s"
    "-w"
  ];

  postInstall = ''
    cp -r ${frontend} $out/frontend-dist
  '';

  meta = with lib; {
    description = "Management dashboard and helper service for CLIProxyAPI";
    homepage = "https://github.com/walkingddd/CPA-Helper";
    license = licenses.mit;
    mainProgram = "cpa-helper";
    platforms = platforms.linux ++ platforms.darwin;
  };
}
