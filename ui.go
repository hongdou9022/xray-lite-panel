package main

import _ "embed"

//go:embed ui/index.html
var indexHTML []byte

//go:embed ui/qrcode.js
var qrcodeJS []byte
