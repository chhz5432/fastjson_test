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

New-Item -ItemType Directory -Force -Path $deps,$build,$results | Out-Null

$artifacts = @(
  @{ Name = 'jmh-core-1.37.jar'; Url = 'https://repo.maven.apache.org/maven2/org/openjdk/jmh/jmh-core/1.37/jmh-core-1.37.jar'; Sha1 = '896f27e49105b35ea1964319c83d12082e7a79ef' },
  @{ Name = 'jmh-generator-annprocess-1.37.jar'; Url = 'https://repo.maven.apache.org/maven2/org/openjdk/jmh/jmh-generator-annprocess/1.37/jmh-generator-annprocess-1.37.jar'; Sha1 = 'da93888682df163144edf9b13d2b78e54166063a' },
  @{ Name = 'jopt-simple-5.0.4.jar'; Url = 'https://repo.maven.apache.org/maven2/net/sf/jopt-simple/jopt-simple/5.0.4/jopt-simple-5.0.4.jar'; Sha1 = '4fdac2fbe92dfad86aa6e9301736f6b4342a3f5c' },
  @{ Name = 'commons-math3-3.6.1.jar'; Url = 'https://repo.maven.apache.org/maven2/org/apache/commons/commons-math3/3.6.1/commons-math3-3.6.1.jar'; Sha1 = 'e4ba98f1d4b3c80ec46392f25e094a6a2e58fcbf' }
)

foreach ($artifact in $artifacts) {
  $target = Join-Path $deps $artifact.Name
  if (-not (Test-Path -LiteralPath $target)) {
    & curl.exe -fL --retry 3 --output $target $artifact.Url
    if ($LASTEXITCODE -ne 0) { throw "Download failed: $($artifact.Url)" }
  }
  $actual = (Get-FileHash -LiteralPath $target -Algorithm SHA1).Hash.ToLowerInvariant()
  if ($actual -ne $artifact.Sha1) { throw "Checksum mismatch for $($artifact.Name)" }
}

$v1Jar = Join-Path $deps 'fastjson-1.2.83.jar'
$compatJar = Join-Path $deps 'fastjson-2.0.62.jar'
$v2Jar = Join-Path $deps 'fastjson2-2.0.62.jar'
$extensionJar = Join-Path $deps 'fastjson2-extension-2.0.62.jar'
$jmhCore = Join-Path $deps 'jmh-core-1.37.jar'
$jmhProcessor = Join-Path $deps 'jmh-generator-annprocess-1.37.jar'
$jopt = Join-Path $deps 'jopt-simple-5.0.4.jar'
$math = Join-Path $deps 'commons-math3-3.6.1.jar'
$jmhRuntime = "$jmhCore;$jopt;$math"

function Compile-Benchmark([string]$SourceDirectory, [string]$OutputDirectory, [string]$LibraryClasspath) {
  New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null
  $sources = @(Get-ChildItem -LiteralPath $SourceDirectory -Recurse -Filter '*.java' | ForEach-Object FullName)
  & $javac --release 17 -encoding UTF-8 -classpath "$jmhCore;$LibraryClasspath" -processorpath "$jmhProcessor;$jmhCore" -d $OutputDirectory $sources
  if ($LASTEXITCODE -ne 0) { throw "Benchmark compilation failed: $SourceDirectory" }
}

function Run-Benchmark([string]$Classes, [string]$LibraryClasspath, [string]$Pattern, [string]$Output) {
  & $java '-Duser.timezone=Asia/Shanghai' -classpath "$Classes;$jmhRuntime;$LibraryClasspath" org.openjdk.jmh.Main $Pattern `
    -bm avgt -tu ns -wi 2 -w 500ms -i 4 -r 500ms -f 2 -t 1 -gc true -rf json -rff $Output
  if ($LASTEXITCODE -ne 0) { throw "JMH failed: $Pattern" }
}

$legacyClasses = Join-Path $build 'bench-legacy'
$nativeClasses = Join-Path $build 'bench-v2'
Compile-Benchmark (Join-Path $root 'bench-legacy') $legacyClasses $v1Jar
Compile-Benchmark (Join-Path $root 'bench-v2') $nativeClasses $v2Jar

Run-Benchmark $legacyClasses $v1Jar 'comparison.bench.LegacyBenchmark' (Join-Path $results 'jmh-fastjson-1.2.83.json')
Run-Benchmark $legacyClasses "$compatJar;$extensionJar;$v2Jar" 'comparison.bench.LegacyBenchmark' (Join-Path $results 'jmh-compat-2.0.62.json')
Run-Benchmark $nativeClasses $v2Jar 'comparison.bench.NativeV2Benchmark' (Join-Path $results 'jmh-fastjson2-2.0.62.json')

Write-Output "JMH completed. Results: $results"

