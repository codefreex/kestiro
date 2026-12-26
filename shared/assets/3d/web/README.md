# Web copies of the 3D models

Compressed copies of `../Kestiro-Infrastructure.glb` and `../Kestiro-Falcon-Mobile.glb` for the
console's Protection map (Coverage page). The originals in `assets/3d/` stay the source of truth.

Made with gltfpack 0.25.0 (MIT, from the meshoptimizer project):

    gltfpack -i ../Kestiro-Infrastructure.glb -o Kestiro-Infrastructure.meshopt.glb -cc -noq -kn -km -ke
    gltfpack -i ../Kestiro-Falcon-Mobile.glb  -o Kestiro-Falcon-Mobile.meshopt.glb  -cc -noq -kn -km -ke

`-cc` applies `EXT_meshopt_compression`; three.js decodes it with the `MeshoptDecoder` it ships.
`-noq` (no quantization), `-kn` (keep named nodes), `-km` (keep materials) and `-ke` (keep extras)
keep the node tree, names, materials and animation clips identical to the originals, which the
scene looks up by name.

| File | Original | Web copy |
| --- | ---: | ---: |
| Kestiro-Infrastructure | 7,970,356 bytes | 3,353,132 bytes |
| Kestiro-Falcon-Mobile | 1,374,608 bytes | 599,320 bytes |

Re-run both commands whenever an original changes.
