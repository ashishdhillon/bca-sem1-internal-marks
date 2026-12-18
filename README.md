# MDU BCA Internal Marks Portal

A single-file web app for faculty to browse BCA internal marks across four semesters. No external scripts, fonts or trackers.

## How the data is protected
- `index.html` holds only encrypted data: gzip, then AES-256-GCM.
- The password is not stored in the file, in this repository or in the browser. "Keep unlocked" stores a key the browser will not export. Locking the portal deletes it.
- The encrypted file is public, so its safety depends on the password being long and unique.

## Change the password
```
node set-password.mjs
git add index.html && git commit -m "Re-encrypt data" && git push
```
Older commits still open with the older password.

## Never commit
Excel sheets, CSV or JSON exports, or any unencrypted student data.
