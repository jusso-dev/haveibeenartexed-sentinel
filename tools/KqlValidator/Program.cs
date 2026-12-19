// Validates every KQL query in the repository against real Microsoft Sentinel / Defender XDR table
// schemas: syntax and semantics (unknown tables, columns, functions, type errors).
// Usage: dotnet run --project tools/KqlValidator -- <repo root>
using System.Text.Json;
using Kusto.Language;
using Kusto.Language.Symbols;
using YamlDotNet.RepresentationModel;

var root = Path.GetFullPath(args.Length > 0 ? args[0] : ".");
var schemaDir = Path.Combine(root, "tools", "schemas");

ScalarSymbol TypeOf(string t) => t switch
{
    "string" => ScalarTypes.String, "int" => ScalarTypes.Int, "long" => ScalarTypes.Long,
    "real" => ScalarTypes.Real, "decimal" => ScalarTypes.Decimal, "datetime" => ScalarTypes.DateTime,
    "timespan" => ScalarTypes.TimeSpan, "bool" => ScalarTypes.Bool, "guid" => ScalarTypes.Guid,
    "dynamic" => ScalarTypes.Dynamic,
    _ => throw new InvalidDataException($"unknown column type {t}")
};

var symbols = new List<Symbol>();
foreach (var file in Directory.GetFiles(schemaDir, "*.json").OrderBy(f => f))
{
    using var doc = JsonDocument.Parse(File.ReadAllText(file));
    var name = doc.RootElement.GetProperty("name").GetString()!;
    var cols = doc.RootElement.GetProperty("columns").EnumerateArray()
        .Select(c => new ColumnSymbol(c.GetProperty("name").GetString()!, TypeOf(c.GetProperty("type").GetString()!)));
    symbols.Add(new TableSymbol(name, cols));
}

// _GetWatchlist: the Sentinel built-in, returning the watchlist columns as written by build_watchlists.py.
var watchlistColumns = "Key:string, Indicator:string, IndicatorType:string, MatchType:string, Pattern:string, Keyword:string, " +
    "Confidence:string, Category:string, Port:string, FirstSeen:string, LastSeen:string, Added:string, " +
    "Sources:string, Reference:string, Context:string, SearchKey:string, _DTItemId:string, LastUpdatedTimeUTC:datetime";
symbols.Add(new FunctionSymbol("_GetWatchlist", "(watchlist: string)", $"{{ datatable({watchlistColumns}) [] }}", ""));

var globals = GlobalState.Default.WithDatabase(new DatabaseSymbol("sentinel", symbols));

var queries = new List<(string File, string Name, string Query)>();
foreach (var dir in new[] { "analytic-rules", "hunting-queries" })
{
    var path = Path.Combine(root, dir);
    if (!Directory.Exists(path)) continue;
    foreach (var file in Directory.GetFiles(path, "*.yaml").OrderBy(f => f))
    {
        var yaml = new YamlStream();
        using var reader = new StringReader(File.ReadAllText(file));
        yaml.Load(reader);
        var map = (YamlMappingNode)yaml.Documents[0].RootNode;
        var query = ((YamlScalarNode)map.Children[new YamlScalarNode("query")]).Value!;
        queries.Add((Path.GetRelativePath(root, file), "query", query));
    }
}
foreach (var dir in new[] { "defender-xdr", "tests/kql" })
{
    var path = Path.Combine(root, dir);
    if (!Directory.Exists(path)) continue;
    foreach (var file in Directory.GetFiles(path, "*.kql", SearchOption.AllDirectories).OrderBy(f => f))
        queries.Add((Path.GetRelativePath(root, file), "kql", File.ReadAllText(file)));
}

var failed = 0;
foreach (var (file, _, query) in queries)
{
    var code = KustoCode.ParseAndAnalyze(query, globals);
    var diags = code.GetDiagnostics().Where(d => d.Severity == "Error").ToList();
    // A query must end in a tabular result: "let x = T;" alone is not a rule.
    if (code.ResultType is not TableSymbol)
        diags.Add(new Diagnostic("KV001", "query does not return a table"));
    if (diags.Count == 0)
    {
        Console.WriteLine($"ok    {file}");
        continue;
    }
    failed++;
    Console.WriteLine($"FAIL  {file}");
    foreach (var d in diags.Take(10))
    {
        var line = d.HasLocation ? query[..Math.Min(d.Start, query.Length)].Count(c => c == '\n') + 1 : 0;
        var snippet = d.HasLocation ? query.Substring(d.Start, Math.Min(d.Length, 60)) : "";
        Console.WriteLine($"      line {line}: {d.Code} {d.Message} [{snippet}]");
    }
}
Console.WriteLine($"{queries.Count - failed}/{queries.Count} queries valid");
return failed == 0 && queries.Count > 0 ? 0 : 1;
