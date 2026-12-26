// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Added to the copy of the code under test: counts which blocks ran.
internal static class KestiroHits
{
    private static readonly byte[] All = System.AppDomain.CurrentDomain.GetData("kestiro-hits") as byte[] ?? new byte[1 << 16];

    internal static void At(int n)
    {
        if (All[n] != 255) All[n]++;
    }
}
