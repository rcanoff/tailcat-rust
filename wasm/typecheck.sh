#!/bin/sh
set -eu
cd "$(dirname "$0")"
mkdir -p target
for entry in ./index.d.mts ../node/index.ts; do
    cat > target/types.json <<EOF
{
    "compilerOptions": {
        "strict": true, "noEmit": true, "module": "NodeNext", "target": "ES2022",
        "paths": {"tailcat": ["../$entry"]},
        "typeRoots": ["../../node/node_modules/@types", "./node_modules/@types"],
        "types": []
    },
    "files": ["../types.test.mts", "../shared.test.mts"]
}
EOF
    tsc -p target/types.json
done
