param(
  [Parameter(Mandatory = $true)]
  [string]$Root
)

$ErrorActionPreference = 'Stop'
$resolvedRoot = (Resolve-Path -LiteralPath $Root).Path
$commonGlobs = @(
  '--hidden',
  '--glob', '!.git/**',
  '--glob', '!target/**',
  '--glob', '!build/**',
  '--glob', '!node_modules/**',
  '--glob', '!*.min.js'
)

function Search([string]$Title, [string]$Pattern) {
  Write-Output "`n### $Title"
  & rg @commonGlobs -n -S --color=never --regexp $Pattern -- $resolvedRoot
  if ($LASTEXITCODE -eq 1) { Write-Output '(no matches)' }
  elseif ($LASTEXITCODE -ne 0) { throw "rg failed in section: $Title" }
}

Search 'Dependency declarations and lock files' 'com\.alibaba[^\r\n]{0,80}fastjson|fastjson(?:2)?[-_.]version|fastjson-(?:1\.2|2\.0)'
Search 'Imports, fully-qualified names, reflection, and service loading' 'com\.alibaba\.fastjson(?:2)?(?:\.|\$)|Class\.forName\([^\n]*fastjson|ServiceLoader[^\n]*fastjson'
Search 'Core parse/serialize/container APIs' '\b(?:JSON|JSONObject|JSONArray|JSONReader|JSONWriter|JSONValidator|TypeReference)\s*(?:\.|<)|\bJSONPath\b'
Search 'Annotations and mix-ins' '@(?:JSONField|JSONType|JSONCreator|JSONPOJOBuilder)|addMixIn|mixIn'
Search 'Reader/writer features and global configuration' 'SerializerFeature|parser\.Feature|JSONReader\.Feature|JSONWriter\.Feature|ParserConfig|SerializeConfig|ObjectReaderProvider|ObjectWriterProvider|DEFAULT_(?:PARSER|GENERATE)|defaultTimeZone|defaultLocale'
Search 'AutoType and type metadata security surface' 'AutoType|autoType|WriteClassName|SupportClassForName|@type|fastjson(?:2)?\.parser\.safeMode|addAccept|addDeny|autoTypeFilter'
Search 'Custom serializers, deserializers, and filters' 'ObjectSerializer|ObjectDeserializer|ObjectWriter|ObjectReader|SerializeFilter|ValueFilter|NameFilter|PropertyFilter|BeforeFilter|AfterFilter|ExtraProcessor|ExtraTypeProvider|ParseProcess'
Search 'Circular/reference and ordering behavior' 'DisableCircularReferenceDetect|ReferenceDetection|\$ref|SortField|MapSortField|OrderedField|LinkedHashMap|WriteNonStringKeyAsString'
Search 'Date, numeric, enum, null, and naming formats' 'WriteDateUseDateFormat|UseISO8601DateFormat|WriterUtilDateAsMillis|dateFormat|timeZone|UseBigDecimal|BigDecimal|BrowserCompatible|WriteLongAsString|WriteEnum|WriteNull|NullAsDefaultValue|SupportSmartMatch|DisableFieldSmartMatch|PropertyNamingStrategy'
Search 'Framework and transport integrations' 'FastJsonHttpMessageConverter|FastJsonConfig|FastJsonRedisSerializer|GenericFastJsonRedisSerializer|FastJsonProvider|Retrofit2ConverterFactory|FastJsonSockJsMessageCodec|FastJsonJsonView|FastJsonpResponseBodyAdvice|fastjson2-extension|RedisSerializer|HttpMessageConverter'
Search 'Persistence, cache, messaging, signatures, and golden JSON fixtures' 'Redis|Kafka|RocketMQ|RabbitMQ|Jms|Jdbc|MyBatis|jsonb?|cache|signature|sign\(|digest|hash|snapshot|golden|fixture|contract|compatib'
Search 'Permissive JSON syntax and JSONPath expressions' 'AllowUnQuotedFieldNames|AllowSingleQuotes|AllowComment|AllowArbitraryCommas|\$\[\?\(|\.\.\*|JSONPath\.(?:eval|read|extract|compile)'
