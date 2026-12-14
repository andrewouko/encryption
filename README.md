# The same encryption in PHP and Node.js

Two matching scripts for when a PHP system and a Node.js system need to read each other's encrypted data: [`encrypt.php`](encrypt.php) and [`encrypt.js`](encrypt.js).

- **AES-256-CBC** keeps the message secret, with a new random IV every time, so the same text never encrypts to the same result.
- **HMAC-SHA-256**, with a second key, shows whether anyone changed it on the way.

For new work, prefer AES-GCM, which does both jobs in one step.
