# Shared files

Descriptions, examples, the GitHub Action, the session helper libraries, sounds
and 3D models. The build of the web console and a few tests look for them beside
the source folder, so copy them there first:

    cp -R shared/assets shared/docs shared/examples shared/integrations ..

`integrations/github-action` is a copy of the folder of that name at the top of
this repository, which is the one a workflow uses. Change both together.

`assets` is not under the Apache License: see `ASSETS.md`.
