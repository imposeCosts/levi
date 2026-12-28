// Runs one eval suite by name: dotnet run --project eval -- regression|exploit
using System;

public static class Program
{
    public static int Main(string[] args)
    {
        var name = args.Length > 0 ? args[0] : "regression";
        var type = Type.GetType(name == "exploit" ? "EvalExploit" : "EvalRegression");
        if (type == null) { Console.Error.WriteLine($"suite {name} not found"); return 2; }
        try
        {
            type.GetMethod("Run")!.Invoke(null, null);
            return 0;
        }
        catch (System.Reflection.TargetInvocationException e)
        {
            Console.Error.WriteLine(e.InnerException);
            return 1;
        }
    }
}
