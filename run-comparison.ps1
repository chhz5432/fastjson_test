param(
  [string]$JdkHome = 'F:\jdk17'
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$deps = Join-Path $root '.deps'
$build = Join-Path $root 'build'
$results = Join-Path $root 'results'
$javac = Join-Path $JdkHome 'bin\javac.exe'
$java = Join-Path $JdkHome 'bin\java.exe'

if (-not (Test-Path -LiteralPath $javac) -or -not (Test-Path -LiteralPath $java)) {
  throw "JDK not found at $JdkHome"
}

$versionProcess = New-Object System.Diagnostics.Process
$versionProcess.StartInfo.FileName = $java
$versionProcess.StartInfo.Arguments = '-version'
$versionProcess.StartInfo.UseShellExecute = $false
$versionProcess.StartInfo.RedirectStandardError = $true
$versionProcess.StartInfo.RedirectStandardOutput = $true
$null = $versionProcess.Start()
$runtimeVersion = $versionProcess.StandardError.ReadToEnd() + $versionProcess.StandardOutput.ReadToEnd()
$versionProcess.WaitForExit()
if ($runtimeVersion -notmatch 'version "17\.') {
  throw "This comparison must run on JDK 17. Actual output: $runtimeVersion"
}

New-Item -ItemType Directory -Force -Path $deps,$build,$results | Out-Null

$artifacts = @(
  @{ Name = 'fastjson-1.2.83.jar'; Url = 'https://repo.maven.apache.org/maven2/com/alibaba/fastjson/1.2.83/fastjson-1.2.83.jar'; Sha1 = '9ee94951bc107d382519975d04bc950b6c6ab297' },
  @{ Name = 'fastjson-2.0.62.jar'; Url = 'https://repo.maven.apache.org/maven2/com/alibaba/fastjson/2.0.62/fastjson-2.0.62.jar'; Sha1 = '4de9e521d9bfebb34890ca9fc404c4bd3e173d81' },
  @{ Name = 'fastjson2-2.0.62.jar'; Url = 'https://repo.maven.apache.org/maven2/com/alibaba/fastjson2/fastjson2/2.0.62/fastjson2-2.0.62.jar'; Sha1 = '9b96073a571470f389a8d2d9b26aded42aeb3239' },
  @{ Name = 'fastjson2-extension-2.0.62.jar'; Url = 'https://repo.maven.apache.org/maven2/com/alibaba/fastjson2/fastjson2-extension/2.0.62/fastjson2-extension-2.0.62.jar'; Sha1 = 'df50bfc2070d7f1041e7ef244d6ed13a75ea658d' },
  @{ Name = 'japicmp-0.23.1.jar'; Url = 'https://repo.maven.apache.org/maven2/com/github/siom79/japicmp/japicmp/0.23.1/japicmp-0.23.1-jar-with-dependencies.jar'; Sha1 = 'e57191ddc78a25ac27a9307e1ae2ed38e8304140' }
)

foreach ($artifact in $artifacts) {
  $target = Join-Path $deps $artifact.Name
  if (-not (Test-Path -LiteralPath $target)) {
    & curl.exe -fL --retry 3 --output $target $artifact.Url
    if ($LASTEXITCODE -ne 0) { throw "Download failed: $($artifact.Url)" }
  }
  $actual = (Get-FileHash -LiteralPath $target -Algorithm SHA1).Hash.ToLowerInvariant()
  if ($actual -ne $artifact.Sha1) {
    throw "Checksum mismatch for $($artifact.Name): expected $($artifact.Sha1), actual $actual"
  }
}

$v1Jar = Join-Path $deps 'fastjson-1.2.83.jar'
$compatJar = Join-Path $deps 'fastjson-2.0.62.jar'
$v2Jar = Join-Path $deps 'fastjson2-2.0.62.jar'
$extensionJar = Join-Path $deps 'fastjson2-extension-2.0.62.jar'
$japicmpJar = Join-Path $deps 'japicmp-0.23.1.jar'
$compatClasspath = "$compatJar;$extensionJar;$v2Jar"
$nativeClasspath = "$v2Jar;$extensionJar"

function Compile-Probe([string]$SourceDirectory, [string]$OutputDirectory, [string]$Classpath) {
  New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null
  $sources = @(Get-ChildItem -LiteralPath $SourceDirectory -Recurse -Filter '*.java' | ForEach-Object FullName)
  & $javac --release 17 -encoding UTF-8 -Xlint:all -classpath $Classpath -d $OutputDirectory $sources
  if ($LASTEXITCODE -ne 0) { throw "Compilation failed for $SourceDirectory" }
}

function Run-Probe([string]$Classes, [string]$Classpath, [string]$MainClass, [string]$Output, [string]$Label) {
  & $java '-Duser.timezone=Asia/Shanghai' '-Dfile.encoding=UTF-8' -classpath "$Classes;$Classpath" $MainClass $Output $Label
  if ($LASTEXITCODE -ne 0) { throw "Probe failed: $Label" }
}

function Run-ProbeWithOption([string]$Classes, [string]$Classpath, [string]$MainClass, [string]$Output, [string]$Label, [string]$JvmOption) {
  & $java '-Duser.timezone=Asia/Shanghai' '-Dfile.encoding=UTF-8' $JvmOption -classpath "$Classes;$Classpath" $MainClass $Output $Label
  if ($LASTEXITCODE -ne 0) { throw "Probe failed: $Label" }
}

$legacyV1Classes = Join-Path $build 'legacy-v1'
$legacyCompatClasses = Join-Path $build 'legacy-compat'
$nativeClasses = Join-Path $build 'native-v2'

Compile-Probe (Join-Path $root 'src-legacy') $legacyV1Classes $v1Jar
Compile-Probe (Join-Path $root 'src-legacy') $legacyCompatClasses $compatClasspath
Compile-Probe (Join-Path $root 'src-v2') $nativeClasses $nativeClasspath

Run-Probe $legacyV1Classes $v1Jar 'comparison.LegacyProbe' (Join-Path $results 'fastjson-1.2.83.tsv') 'fastjson-1.2.83'
Run-Probe $legacyCompatClasses $compatClasspath 'comparison.LegacyProbe' (Join-Path $results 'compat-2.0.62-source.tsv') 'compat-2.0.62-source'
# This is deliberately the bytecode compiled against 1.2.83, run without the 1.2.83 jar.
Run-Probe $legacyV1Classes $compatClasspath 'comparison.LegacyProbe' (Join-Path $results 'compat-2.0.62-binary.tsv') 'compat-2.0.62-binary'
Run-Probe $nativeClasses $nativeClasspath 'comparison.NativeV2Probe' (Join-Path $results 'fastjson2-2.0.62.tsv') 'fastjson2-2.0.62'
Run-ProbeWithOption $legacyV1Classes $v1Jar 'comparison.LegacyProbe' (Join-Path $results 'fastjson-1.2.83-safemode.tsv') 'fastjson-1.2.83-safemode' '-Dfastjson.parser.safeMode=true'
Run-ProbeWithOption $legacyCompatClasses $compatClasspath 'comparison.LegacyProbe' (Join-Path $results 'compat-2.0.62-old-safemode-property.tsv') 'compat-2.0.62-old-safemode-property' '-Dfastjson.parser.safeMode=true'
Run-ProbeWithOption $legacyCompatClasses $compatClasspath 'comparison.LegacyProbe' (Join-Path $results 'compat-2.0.62-v2-safemode-property.tsv') 'compat-2.0.62-v2-safemode-property' '-Dfastjson2.parser.safeMode=true'
Run-ProbeWithOption $nativeClasses $nativeClasspath 'comparison.NativeV2Probe' (Join-Path $results 'fastjson2-2.0.62-safemode.tsv') 'fastjson2-2.0.62-safemode' '-Dfastjson2.parser.safeMode=true'

$apiXml = Join-Path $results 'api-diff.xml'
$apiHtml = Join-Path $results 'api-diff.html'
& $java -jar $japicmpJar --old $v1Jar --new $compatJar --old-classpath . --new-classpath $compatClasspath `
  -a public --only-modified --ignore-missing-classes --xml-file $apiXml --html-file $apiHtml --report-only-filename | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'JApiCmp failed' }

[xml]$api = Get-Content -Raw -LiteralPath $apiXml
$apiSummary = @(
  "metric`tcount"
  "removed_public_classes`t$($api.SelectNodes("//class[@changeStatus='REMOVED']").Count)"
  "binary_incompatible_public_classes`t$($api.SelectNodes("//class[@binaryCompatible='false']").Count)"
  "source_incompatible_public_classes`t$($api.SelectNodes("//class[@sourceCompatible='false']").Count)"
  "removed_public_methods`t$($api.SelectNodes("//method[@changeStatus='REMOVED']").Count)"
  "removed_public_constructors`t$($api.SelectNodes("//constructor[@changeStatus='REMOVED']").Count)"
  "removed_public_fields`t$($api.SelectNodes("//field[@changeStatus='REMOVED']").Count)"
)
Set-Content -LiteralPath (Join-Path $results 'api-summary.tsv') -Value $apiSummary -Encoding UTF8

$manifest = @(
  "runtime`t$($runtimeVersion.Trim() -replace "`r?`n", ' | ')"
  "timezone`t$([TimeZoneInfo]::Local.Id)"
)
foreach ($artifact in $artifacts) {
  $target = Join-Path $deps $artifact.Name
  $manifest += "$($artifact.Name)`tsha256:$((Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash.ToLowerInvariant())"
}
Set-Content -LiteralPath (Join-Path $results 'environment.tsv') -Value $manifest -Encoding UTF8

Write-Output "Comparison completed. Results: $results"
