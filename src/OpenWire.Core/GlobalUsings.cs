// Explicit global usings mirroring the SDK implicit usings enabled in
// Directory.Build.props. These make the sources self-describing for tools
// (e.g. rust-anything's generated recording driver) that compile the project
// files with ImplicitUsings disabled. No behavioral change.
global using System;
global using System.Collections.Generic;
global using System.IO;
global using System.Linq;
global using System.Net.Http;
global using System.Threading;
global using System.Threading.Tasks;
