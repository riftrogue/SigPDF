# PDF fixtures

Use synthetic PDFs for the browser proof of concept. Never use real Aadhaar documents.
PDFs are ignored by Git by default. Document how to reproduce each synthetic fixture here.

`encrypted.txt` contains a base64-encoded, unsigned, single-page PDF with AES-128
encryption and the test password `synthetic`. To regenerate it, run
`python generate.py` here with `pypdf[crypto]==7.4.1` installed. Encryption
randomness can change the bytes. Running the tests needs no Python packages.

`signed.txt` contains a synthetic AES-128 encrypted PDF with one self-signed
detached CMS signature. Its password is also `synthetic`. The 4096-byte slot
includes zero padding. No private key is saved.

To regenerate, use the same Python environment as above with Node.js and
`node-forge@1.4.5` available to `sign.cjs` via a temporary NODE_PATH. Run
`python signed.py`. The script reserves space, patches byte offsets and signs
the two original spans after encryption. Regeneration changes the key and
ciphertext. If the PDF layout changes, review the expected ranges in the test.

The standalone CMS fixture `attributes.txt` exercises signed attributes. Generate
it with the same NODE_PATH using
`printf 'synthetic signed bytes' | node sign.cjs --attributes | base64 > attributes.txt`.

`chain.ts` uses Web Crypto and PKI.js to generate temporary RSA keys and synthetic
certificates during tests. It replaces only the reserved CMS slot of an in-memory
copy of the signed sample and signs the original spans. No key files are written.
