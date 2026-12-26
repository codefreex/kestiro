// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Adds a counter at the start of every block of the C# files given on
// standard input. It changes only the copy inside the isolated run and uses
// the compiler that comes with the .NET SDK.
using System;
using System.IO;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

internal sealed class KestiroCounters : CSharpSyntaxRewriter
{
    private int _n;
    private KestiroCounters(int start) { _n = start; }

    private StatementSyntax Hit() => SyntaxFactory.ParseStatement("global::KestiroHits.At(" + (_n++ & 0xffff) + ");");

    public override SyntaxNode VisitBlock(BlockSyntax node)
    {
        var b = (BlockSyntax)base.VisitBlock(node);
        // On the same line, so line numbers in a crash stay right.
        return b.WithStatements(b.Statements.Insert(0, Hit()));
    }

    public override SyntaxNode VisitSwitchSection(SwitchSectionSyntax node)
    {
        var s = (SwitchSectionSyntax)base.VisitSwitchSection(node);
        return s.WithStatements(s.Statements.Insert(0, Hit()));
    }

    private static int Main()
    {
        int n = 1, files = 0;
        for (string f; (f = Console.ReadLine()) != null;)
        {
            try
            {
                var text = File.ReadAllText(f);
                if (text.Contains("KestiroHits") || text.Contains("unsafe ") && text.Contains("constexpr")) continue;
                var r = new KestiroCounters(n);
                var root = r.Visit(CSharpSyntaxTree.ParseText(text, new CSharpParseOptions(LanguageVersion.Preview)).GetRoot());
                n = r._n;
                File.WriteAllText(f, root.ToFullString());
                files++;
            }
            catch (Exception e) { Console.WriteLine("no counters in " + f + ": " + e.Message); }
        }
        Console.WriteLine("counters: " + (n - 1) + " in " + files + " files");
        return 0;
    }
}
