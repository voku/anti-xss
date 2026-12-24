# HTML from the test suites of other sanitizers

Used by `tests/SanitizerSuitesTest.php` and `tests/browser/sanitizer-suites.php`.

| File | Project | Language | Revision | License |
|------|---------|----------|----------|---------|
| `owasp-java-html-sanitizer.json` | [OWASP/java-html-sanitizer](https://github.com/OWASP/java-html-sanitizer) | Java | `d37809ef3d8a901060ff13b56022037cc9b2b6bb` | BSD-2-Clause (or Apache-2.0) |
| `owasp-antisamy.json` | [nahsra/antisamy](https://github.com/nahsra/antisamy) | Java | `21b9717ea89f24fc802bcd3f4a85ebc49c737432` | BSD-3-Clause |
| `mganss-htmlsanitizer.json` | [mganss/HtmlSanitizer](https://github.com/mganss/HtmlSanitizer) | C# | `1267dcb559a6e74400402b0f10f11e180b312a97` | MIT |

`AntiSamyTest.java` of the java-html-sanitizer is derived from AntiSamy, so its strings are in `owasp-antisamy.json`.

## What was changed

- Only the string literals of the tests were taken (all that contain a `<` or a `&`), in their order and with the name of
  the test (`TestClass::method`). Inputs, expected results and parts of both are not separated: every string is an input here.
- The expected results of the projects are not used. They keep only the tags and attributes of a list, this library
  removes what is dangerous. The second value of every case is the output of this library (`null`: not changed).
- Left out: strings that are not valid UTF-8 (unpaired surrogates), messages of the tests, and a regular expression
  that is only used for a speed comparison.
- Inputs that the tests build in loops are in `SanitizerSuitesTest::testRepeatedHtml()`.

## Licenses

### OWASP Java HTML Sanitizer

```text
Copyright (c) 2011, Mike Samuel
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

1. Redistributions of source code must retain the above copyright
   notice, this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright
   notice, this list of conditions and the following disclaimer in the
   documentation and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

### OWASP AntiSamy

```text
Copyright (c) 2007-2022, Arshan Dabirsiaghi, Jason Li

All rights reserved.

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following 
conditions are met:

1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer 
in the documentation and/or other materials provided with the distribution.

3. Neither the name of OWASP nor the names of its contributors may be used to endorse or promote products derived from this software
without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE 
COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, 
BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED 
AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY 
OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

### HtmlSanitizer

```text
The MIT License (MIT)

Copyright (c) 2013-2016 Michael Ganss and HtmlSanitizer contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
