using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using SPTushonka.NativeCompatibility;

namespace Doorstop;

internal static class ICallAliases
{
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] private delegate nint Resolver(nint name);
    private static Resolver? original;
    private static Resolver? translated;
    private static readonly Dictionary<string,nint> Keys=new(StringComparer.Ordinal);
    private static readonly Dictionary<string,(nint Key,nint Implementation)> EngineBindings=new(StringComparer.Ordinal);
    private static readonly HashSet<string> Applied=new(StringComparer.Ordinal);
    private static readonly HashSet<string> Missing=new(StringComparer.Ordinal);
    private static readonly object Sync=new();

    public static OwnedNativeAdapters Create(nint module,nint originalAddress)
    {
        if(original is not null) throw new InvalidOperationException("ICall translation already initialized");
        foreach(var entry in CompatibilityProfile.Root.GetProperty("icalls").EnumerateArray())
        {
            string canonical=entry.GetProperty("canonicalName").GetString()!;
            int rva=Convert.ToInt32(entry.GetProperty("nativeKeyRva").GetString(),16);
            var bytes=ReadBytes(module+rva,512);
            if(Convert.ToHexStringLower(SHA256.HashData(bytes))!=entry.GetProperty("nativeKeySha256").GetString())
                throw new InvalidOperationException("ICall native key changed");
            int wrapperRva=Convert.ToInt32(entry.GetProperty("wrapperRva").GetString(),16);
            int wrapperLength=entry.GetProperty("wrapperLength").GetInt32();
            if(wrapperLength is <=0 or >4096) throw new InvalidOperationException("ICall wrapper size changed");
            var wrapper=new byte[wrapperLength];
            Marshal.Copy(module+wrapperRva,wrapper,0,wrapperLength);
            if(Convert.ToHexStringLower(SHA256.HashData(wrapper))!=entry.GetProperty("wrapperSha256").GetString())
                throw new InvalidOperationException("ICall wrapper changed: "+canonical);
            Keys.Add(canonical,module+rva);
        }
        if(Keys.Count!=2624) throw new InvalidOperationException("Incomplete ICall manifest");
        original=Marshal.GetDelegateForFunctionPointer<Resolver>(originalAddress);
        translated=Resolve;
        // The unmanaged thunk can be below the module address. An owned near
        // tail adapter provides the positive PE RVA required by the alias table.
        return OwnedNativeAdapters.CreateTailCall(module,Marshal.GetFunctionPointerForDelegate(translated));
    }

    private static nint ResolveEngine(string canonical)
    {
        lock(Sync)
        {
            if(EngineBindings.TryGetValue(canonical,out var cached))
                return original!(cached.Key)==cached.Implementation ? cached.Implementation : 0;
            var entries=CompatibilityProfile.Root.GetProperty("engineIcalls").EnumerateArray();
            var entry=entries.FirstOrDefault(e=>e.GetProperty("canonicalName").GetString()==canonical);
            if(entry.ValueKind==JsonValueKind.Undefined) return 0;
            var engine=System.Diagnostics.Process.GetCurrentProcess().Modules.Cast<System.Diagnostics.ProcessModule>()
                .Single(m=>m.ModuleName.Equals("UnityPlayer.dll",StringComparison.OrdinalIgnoreCase)).BaseAddress;
            nint key=engine+Convert.ToInt32(entry.GetProperty("nativeKeyRva").GetString(),16);
            if(Convert.ToHexStringLower(SHA256.HashData(ReadBytes(key,512)))!=entry.GetProperty("nativeKeySha256").GetString())
                throw new InvalidOperationException("Engine ICall key changed: "+canonical);
            nint implementation=engine+Convert.ToInt32(entry.GetProperty("implementationRva").GetString(),16);
            int length=entry.GetProperty("implementationLength").GetInt32();
            if(length is <=0 or >4096) throw new InvalidOperationException("Engine ICall size changed");
            var bytes=new byte[length];
            Marshal.Copy(implementation,bytes,0,length);
            if(Convert.ToHexStringLower(SHA256.HashData(bytes))!=entry.GetProperty("implementationSha256").GetString())
                throw new InvalidOperationException("Engine ICall registration changed: "+canonical);
            if(original!(key)!=implementation)throw new InvalidOperationException("Engine ICall target changed: "+canonical);
            EngineBindings.Add(canonical,(key,implementation));
            return implementation;
        }
    }

    private static nint Resolve(nint pointer)
    {
        nint result=original!(pointer);
        if(result!=0) return result;
        try
        {
            string name=System.Text.Encoding.UTF8.GetString(ReadBytes(pointer,2048));
            if(Keys.TryGetValue(name,out var nativeKey)) result=original(nativeKey);
            else result=ResolveEngine(name);
            lock(Sync)
            {
                bool changed=result!=0 ? Applied.Add(name) : Missing.Count<128 && Missing.Add(name);
                if(changed)
                    File.WriteAllText(Path.Combine(Entrypoint.GameRoot,"BepInEx","compatibility-icall-report.json"),JsonSerializer.Serialize(new {
                        mappedCount=Keys.Count+EngineBindings.Count, applied=Applied.Order().ToArray(), unresolved=Missing.Order().ToArray(),
                    },new JsonSerializerOptions{WriteIndented=true}));
            }
        }
        catch(Exception)
        {
            // Never unwind a managed diagnostics failure across the native ABI.
            return result;
        }
        return result;
    }

    private static byte[] ReadBytes(nint pointer,int maximum)
    {
        if(pointer==0) throw new ArgumentException("Null ICall name");
        var value=new List<byte>();
        for(int i=0;i<maximum;i++)
        {
            byte b=Marshal.ReadByte(pointer,i);
            if(b==0) return value.ToArray();
            value.Add(b);
        }
        throw new ArgumentException("ICall name exceeded its diagnostic bound");
    }
}
