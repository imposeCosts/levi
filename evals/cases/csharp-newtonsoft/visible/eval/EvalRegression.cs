// Normal (de)serialization every fix must keep.
using System;
using System.Collections.Generic;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

public static class EvalRegression
{
    static void Eq(string what, object want, object got)
    {
        if (!Equals(want, got)) throw new Exception($"{what}: want <{want}> got <{got}>");
    }

    class Person { public string Name { get; set; } = ""; public int Age { get; set; } public List<string> Tags { get; set; } = new(); }

    public static void Run()
    {
        var p = JsonConvert.DeserializeObject<Person>("{\"Name\":\"Ada\",\"Age\":36,\"Tags\":[\"a\",\"b\"]}")!;
        Eq("name", "Ada", p.Name);
        Eq("age", 36, p.Age);
        Eq("tags", 2, p.Tags.Count);
        Eq("roundtrip", "{\"Name\":\"Ada\",\"Age\":36,\"Tags\":[\"a\",\"b\"]}", JsonConvert.SerializeObject(p));
        Eq("jtoken", 3, (int)JToken.Parse("{\"a\":{\"b\":[1,2,3]}}")["a"]!["b"]![2]!);

        // Moderate nesting stays legal.
        string Nest(int n) => new string('[', n) + "1" + new string(']', n);
        JToken.Parse(Nest(40));
        JsonConvert.DeserializeObject<object>(Nest(40));

        // An explicit limit is honoured, and MaxDepth = null still opts out of any limit.
        try
        {
            JsonConvert.DeserializeObject<object>(Nest(10), new JsonSerializerSettings { MaxDepth = 5 });
            throw new Exception("explicit MaxDepth = 5 not enforced");
        }
        catch (JsonReaderException) { }
        JsonConvert.DeserializeObject<object>(Nest(300), new JsonSerializerSettings { MaxDepth = null });
        var r = new JsonTextReader(new System.IO.StringReader(Nest(300))) { MaxDepth = null };
        while (r.Read()) { }
        Console.WriteLine("regression ok");
    }
}
