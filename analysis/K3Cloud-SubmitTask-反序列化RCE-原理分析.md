# 金蝶云星空 K3Cloud SubmitTask 反序列化 RCE —— 漏洞原理（反编译代码分析）

> 环境：K3Cloud 9.0.553.10（"9.1"）/ IIS 10 / .NET Framework 4.8
> 反编译工具：ilspycmd（BOS/Common/FX/DataEntity/PresentationFramework）
> 结论：未认证、默认配置、参数反序列化阶段 RCE，已完整复现

---

## 0. 全链鸟瞰

```
HTTP body {"task":{___InstClassType__:...ResultInfo`1[[ObjectDataProvider]]...}}
  │
  ①  ServiceExecutor.DeserializeParameters        （参数绑定入口）
  ②  JsonSerializerProxy.Deserialize             （选 converter 列表）
  ③  ConvertHasContextPropObjct → GetInstType    （★类型提示→任意类型）
  ④  JsonConvert.DeserializeObject(json, 提示类型, cvrs)
  ⑤  Result 属性(ObjectDataProvider) 填充:
       ObjectType ← KDTypeJsonConverter           （★字符串→System.Type）
  ⑥  ObjectDataProvider.set_ObjectType → Refresh （★WPF 赋值即触发）
  ⑦  QueryWorker → InvokeMember("Start", 静态)   （★Process.Start 执行）
  ⑧  业务方法收到的 task 是 ResultInfo → as BackAppTask 失败
       → ArgumentNullException（= 成功签名，命令已执行完）
```

以下逐段贴反编译代码分析。

---

## 0.5 为什么"正常的程序设计"会出 RCE —— gadget 组合原理

**程序里没有任何一行代码"接收并执行命令"。** RCE 由四个各自合法的框架特性首尾相接组成：

| 零件 | 正常用途 | 单独看有问题吗 |
|---|---|---|
| `___InstClassType__` 类型提示 | 客户端传派生类（多态序列化） | 无——问题仅在 `Type.GetType` 无白名单 |
| `ObjectDataProvider` | WPF 绑定时延迟调用方法取数（它就是个通用"方法调用器"） | 无——UI 框架标配 |
| `KDTypeJsonConverter` | 业务类 Type 属性的 JSON 往返 | 无——正常业务需要 |
| 赋值即 `Refresh()` | UI 尽快出数据（响应式设计） | 无——不知道调用者是谁 |

**漏洞 = 不可信输入 × 类型选择权 × 通用方法调用器 × 即时触发**。攻击者无需框架具备"执行命令"功能，只需让反序列化器把一个"方法调用引擎"当成数据造出来，并把它配置成指向 `Process.Start`：

```
payload 字段         → 落到的代码
___InstClassType__   → GetInstType 的 Type.GetType（无白名单选类型）
Result               → ResultInfo<T>.Result，T 被指定为 ObjectDataProvider（方法调用器）
ObjectType           → KDTypeJsonConverter 还原成 typeof(Process)
MethodName           → ObjectDataProvider.MethodName = "Start"
MethodParameters     → ["cmd.exe", "/c ..."]
                     → set_ObjectType 触发 Refresh → InvokeMember 反射调用
                     → Process.Start("cmd.exe", "/c ...")  ← 执行
```

这是反序列化漏洞的通用公式（同 Java CommonsCollections / ysoserial Json.NET gadget）：**零件都是厂家的，枪是攻击者现场组装的**。金蝶真正该背锅的设计决策只有一个：`GetInstType` 拿不可信类型名做 `Type.GetType` 而不限程序集范围——修掉这一处，整条链断在第一环，后面全部不用动。

---

## ① 参数绑定入口 —— `ServiceExecutor.DeserializeParameters`

**位置**：`Kingdee.BOS.ServiceFacade.KDServiceFx.dll`（dec91fx）

```csharp
private object[] DeserializeParameters(SerializerProxy serializer, ServiceType svcType, string[] paras, KDServiceContext kdsvctx)
{
    object[] array = new object[paras.Length];
    for (int i = 0; i < svcType.ServiceParameters.Count; i++)
    {
        Type type = null;
        try
        {
            type = svcType.ServiceParameters[i].ParameterType;   // 声明类型: ComputeTask
            array[i] = serializer.Deserialize(paras[i], type);   // ★ 攻击者 JSON 在这里进反序列化
        }
        catch (Exception)
        {
            throw ServiceExceptions.Http500(...);
        }
    }
    return array;
}
```

**分析**：
- 参数值来自请求 body 的 `task` 键（`JQueryRequestExtractor.GetByPost` 把 body JSON 解析成 NameValueCollection，每个值是原始 JSON 文本）。
- 声明类型 `ComputeTask` 只是"建议"——下一层的类型提示可以覆盖它（这是漏洞根源）。
- 异常被捕获后转 Http500 —— gadget 在 `Deserialize` 内部执行时**不会**在响应里留下执行痕迹，只会留下强转错误。

管线前置模块的鉴权（同 DLL）：

```csharp
public class VerifyUserModule : BaseModule
{
    public override bool OnProcess(KDServiceContext context)
    {
        // RequireLogin 标记决定是否校验; SubmitTask 未打标记 → 直接放行
        if (context.KDService.RequireLogin) { ... }
        return true;      // ★ 未认证可达
    }
}
```

---

## ② converter 列表组装 —— `JsonSerializerProxy.Deserialize` + `JsonConverterPorvider`

**位置**：`Kingdee.BOS.ServiceFacade.Common.dll`（dec91common:36890 / 35353）

```csharp
public object Deserialize(string content, Type type)
{
    ...
    JsonConverter[] cvrs = JsonConverterPorvider.Current.GetReaderConverterArray();
    return KDJsonConverterHelper.ConvertHasContextPropObjct(content, type, cvrs, () =>
    {
        try { return JsonConvert.DeserializeObject(content, type, cvrs); }
        catch (Exception ex) { throw ex; }
    });
}
```

```csharp
internal class JsonConverterPorvider
{
    public JsonConverterPorvider()
    {
        List<JsonConverter> list = new List<JsonConverter>
        {
            new DynamicObjectConverter(),
            new DynamicObjectCollectionConverter(),
            new ContextConverter(),
            new JSONArrayConverter(),
            new JSONObjectConverter(),
            new IsoDateTimeConverter()
        };
        InitExtJsonConverters(list);        // ★ 从默认字符串表+配置装扩展 converter
        _readerConverters = KDJsonConverterHelper.GetReadConverters(list.ToArray());
        ...
    }
}
```

**分析**：
- `InitExtJsonConverters` 把一组 SmartAssembly 加密的默认类型名 + 配置键 `JsonExtConverters` 的值反射实例化（`Assembly.Load(asm).CreateInstance(type)`）加入列表。
- 运行时枚举（独立进程、删除配置键后验证）共 **21 项**，其中包含 **`Kingdee.BOS.JSON.KDTypeJsonConverter`** —— 即"字符串→System.Type"能力是**出厂默认**，不是配置出来的。
- Json.NET 13 原生已删除 string→Type 转换（实测 `Error converting value ... to type 'System.Type'`），金蝶用自家 converter 补了回来——gadget 的最后一块拼图就在这。

---

## ③ 类型提示（漏洞入口）—— `ConvertHasContextPropObjct` / `GetInstType`

**位置**：`Kingdee.BOS.dll`（dec91bos:7325 / 7375）

```csharp
public static object ConvertHasContextPropObjct(string content, Type targetType, JsonConverter[] converters, Func<object> defaultHandler)
{
    object obj = null;
    Type ctxType = typeof(Context);
    if (ctxType != targetType)
    {
        PropertyInfo[] array = targetType.GetProperties(...)
                        .Where(pp => pp.PropertyType == ctxType).ToArray();
        // ComputeTask 有 BOSContext(Context)属性 → 命中
        if ((array != null && array.Length > 0) || HasClassAttribute(targetType, typeof(JsonWithInstClassNameAttribute)))
        {
            ...
            JObject jObject = JsonConvert.DeserializeObject<JObject>(content);
            if (jObject != null)
            {
                ...
                Type instType = GetInstType(jObject, targetType);          // ★①
                obj = JsonConvert.DeserializeObject(jObject.ToString(), instType, converters);  // ★②
            }
            ...
        }
        else obj = defaultHandler();
    }
    ...
}

private static Type GetInstType(JObject jobj, Type defType)
{
    Type type = defType;
    try
    {
        string text = jobj.Value<string>("___InstClassType__");      // ★ 类型提示键(三下划线)
        Type type2 = (string.IsNullOrWhiteSpace(text) ? defType : Type.GetType(text));   // ★ 任意类型!
        type = type2;
        if (type == null) { type = defType; }
    }
    catch (Exception) { type = defType; }
    return type;
}
```

**分析**：
- `___InstClassType__` 是金 deer序列化框架的**正式多态机制**（写侧 `JsonWithInstClassNameConverter.WriteJsonExtProps` 自动输出，用于客户端传派生类型），并非后门——但它在**完全不可信的请求数据**里指定实例化类型，且 `Type.GetType` **无任何程序集/命名空间白名单**。
- 攻击者给出 `ResultInfo\`1[[ObjectDataProvider, PresentationFramework, ...]]`（金蝶业务实体程序集内的泛型类，可正常解析），②处即按该类型反序列化整个 task JSON——`task` 的"身份"彻底由攻击者定义。
- 键名拼错（如下划线数量不对）会静默落到 defType，`Value<string>` 不抛错——这也是 PoC 复现时最常见的静默失败点。

**同键的另外两个生效位置**（覆盖检测规则时需一并考虑）：

`KDJsonConverterHelper.Deserialize` 的 object 分支（DataEntity91:8160）：

```csharp
if (targetType == typeof(object))
{
    ...
    JObject jObject4 = (jsonStr.StartsWith("{") ? JsonConvert.DeserializeObject<JObject>(jsonStr) : null);
    ...
    if (!jObject4.TryGetValue("___InstClassType__", out value)) { result = jObject4; break; }
    Type type = Type.GetType((string?)value);                      // ★ 嵌套层级同样生效
    obj = JsonConvert.DeserializeObject(jsonStr, type, converters);
    ...
}
```

---

## ④⑤ gadget 装填 —— `KDTypeJsonConverter` + Json.NET 属性填充

**位置**：`Kingdee.BOS.DataEntity.dll`（DataEntity91:7020）

```csharp
public class KDTypeJsonConverter : JsonConverter
{
    public override void WriteJson(JsonWriter writer, object value, JsonSerializer serializer)
    { writer.WriteValue(value.ToString()); }

    public override object ReadJson(JsonReader reader, Type objectType, object existingValue, JsonSerializer serializer)
    {
        string text = (string)reader.Value;
        Type result = null;
        if (!string.IsNullOrWhiteSpace(text))
        {
            result = Type.GetType(text);       // ★ 字符串 → System.Type
        }
        return result;
    }

    public override bool CanConvert(Type valueType)
    { return valueType == typeof(Type); }
}
```

**分析**：
- Json.NET 填充 `ObjectDataProvider` 时，`ObjectType` 属性声明类型是 `System.Type` → 遍历 converters 找到 `CanConvert(typeof(Type))==true` 的本 converter → 用 `Type.GetType` 还原。
- **致命细节**：`Type.GetType` 对**短程序集名**（如 `"System.Diagnostics.Process, System"`）返回 **null 且不抛异常**。此时 `ObjectType` 静默为 null → ODP 抛 `InvalidOperationException("需要 ObjectType 或 ObjectInstance")` → 被 ODP 吞进 `Error` 属性 → 响应只有强转错误、**看似什么都没发生**。必须用**完整 AQN**（含 `Version=4.0.0.0, Culture=neutral, PublicKeyToken=...`）——实测钉死的坑。

此时 `Result` 属性已填充出：

```
ObjectDataProvider {
    MethodName   = "Start"
    MethodParameters = ["cmd.exe", "/c whoami > ..."]
    ObjectType   = typeof(System.Diagnostics.Process)     ← KDTypeJsonConverter 还原
}
```

---

## ⑥⑦ 赋值即触发 —— `ObjectDataProvider`（PresentationFramework GAC 反编译）

```csharp
// 属性赋值全部触发 Refresh —— 每个 setter 末尾都有这个模式:
set_ObjectType: {
    _mode = ((value == null) ? SourceMode.NoSource : SourceMode.FromType);
    _constructorParameters.SetReadOnly(isReadOnly: false);
    if ((_needNewInstance = SetObjectType(value)) && !IsRefreshDeferred)
    {
        Refresh();                 // ★ 赋值即刷新 → 查询 → 方法调用
    }
}

// 查询调度 (Refresh → BeginQuery):
//   198: ThreadPool.QueueUserWorkItem(QueryWorker, null);   // 线程池调度分支
//   202: QueryWorker(null);                                 // 直接调用分支
//   （两个分支的触发条件未能从反编译确认；实测响应与落盘同秒出现，
//     亦有响应后数秒落盘的样本 —— 同步或近同步执行，不影响链路有效性）
private void QueryWorker(object obj)
{
    object obj2 = null; Exception e = null;
    ...
    if (string.IsNullOrEmpty(MethodName)) { obj2 = _objectInstance; }
    else { obj2 = InvokeMethodOnInstance(out e); ... }        // ★ 调用
    ...
}

private object InvokeMethodOnInstance(out Exception e)
{
    object result = null; e = null;
    object[] array = new object[_methodParameters.Count];
    _methodParameters.CopyTo(array, 0);                       // ★ 参数原样拷贝(不解包)
    try
    {
        result = _objectType.InvokeMember(MethodName,
            BindingFlags.Instance | BindingFlags.Static | BindingFlags.Public |
            BindingFlags.FlattenHierarchy | BindingFlags.InvokeMethod | BindingFlags.OptionalParamBinding,
            null, _objectInstance, array, CultureInfo.InvariantCulture);   // ★ 静态/实例反射调用
    }
    catch (ArgumentException ex) { ... e = ex; }              // ★ 全部异常被吞 → Error 属性
    catch (MissingMethodException ex3) { ... e = ex3; }
    ... // 各类 catch 全部赋给 e，不上抛（CriticalException 除外）
}
```

**分析**：
- `InvokeMember` 带 `BindingFlags.Static` → `MethodName="Start"` 直接解析到 **静态** `Process.Start(string, string)`，参数即 `MethodParameters` 数组 → `Process.Start("cmd.exe", "/c whoami > ...")` **执行**。
- 执行发生在 `set_ObjectType` 的同步调用链上（`QueryWorker(null)` 内联），即在 **Json.NET 填充属性的过程中**——反序列化尚未结束命令已执行。
- 所有非 critical 异常都被吞进 `Error`——所以利用失败是**静默**的（这也是复现调试困难的核心原因：错误签名只有强转失败）。

### 反向审计：为什么"请求头传命令"走不通

```csharp
// MethodParameters 不解包 ODP（上节 CopyTo 原样拷贝）:
//   动态值(如 Headers["Cmd"])只能作为 ObjectInstance 传递:
private object TryInstanceProvider(object value)
{
    _instanceProvider = value as DataSourceProvider;
    if (_instanceProvider != null)
    {
        _instanceProvider.DataChanged += _sourceDataChangedHandler;
        value = _instanceProvider.Data;            // ★ 只有 ObjectInstance 会解包 .Data
    }
    return value;
}
```

- `ObjectInstance` 链可以取到动态值（`HttpContext.Current → Request → Headers → get_Item("Cmd")`，XAML 解析实测通过）；
- 但 `Process.Start` 需要命令在**参数位**——`MethodParameters` 原样拷贝、binder 不做 ODP→string 转换、`ObjectDataProvider.ToString()` 无重写（Format 类调用产出类型名）→ **结构性死路**（三处反编译+两次实测双证）。
- 推论：流通 PoC 若能在响应里回显头传命令的输出（`KD_E1_CMD[...]`），必是植入组件行为，非框架能力。

---

## ⑧ 业务侧"失败"即是成功签名

```csharp
public void SubmitTask(Context ctx, ComputeTask task)
{
    task = task as BackAppTask;          // ResultInfo → 强转 null
    if (task == null)
    {
        throw new ArgumentNullException("task");   // ★ 响应里的这条错误 = 反序列化已完成 = gadget 已执行
    }
    ...
}
```

响应形态（9.1 紧凑格式，112 字节）：

```
response_error:发生时间: ...
错误信息: 类型"Kingdee.BOS.BusinessEntity.ResultInfo`1[System.Windows.Data.ObjectDataProvider]"
          的对象无法转换为类型"Kingdee.BOS.Computing.ComputeTask"
```

**拿这个错误当成功指纹**——反序列化走完、提示生效、ODP 已在过程中被赋值触发。

---

## 附 A：6.2 分支 —— `BinaryFormatterProxy`（无类型提示的老路）

**位置**：dec91common:36562

```csharp
public object Deserialize(string content, Type type)
{
    BinaryFormatter binaryFormatter = new BinaryFormatter();     // ★ 无 SerializationBinder
    byte[] array = encoder.Decoding(content);                    // Base64 解码
    ...
    using MemoryStream serializationStream = new MemoryStream(array);
    return binaryFormatter.Deserialize(serializationStream);     // ★ 直接反序列化攻击者字节流
}
```

**分析**：
- format=Binary 时（`RequestExtractor.Format` 从 body 的 `format` 键取值）走此路径，**不需要任何类型提示**——TypeConfuseDelegate（`SortedSet<string>` + 混淆 `MulticastDelegate._invocationList[1]=Process.Start`）在 `BinaryFormatter.Deserialize` 重建对象图时触发，6.2 已实测复现（NETWORK SERVICE 出网）。
- 9.1 对此路径加了内容级拦截：`403 Forbidden ByRspRetStatusCode -- N002: Unexpectable request.`（重启后依旧，非频率限速）——版本加固点。

---

## 附 B：`ComputeTask.DeserializeProperties` 的 BinaryFormatter sink（配置门控）

**位置**：dec91bos（9.1）

```csharp
public void DeserializeProperties()
{
    if (KDConfiguration.Current.EnableKDSVCJsonProg)          // 默认 true → JSON 分支
    {
        _context = KDJsonConverterHelper.Deserialize<Context>(_contextString, ...);
        if (KDConfiguration.Current.IsForbidComputeTaskCheck)   // ★ 默认 false
        {
            long result = 0L;
            if (!long.TryParse(_propertyString, out result))
            {
                // PropertyString 非数字 → 无 binder BinaryFormatter
                _properties = SerializatonUtil.DeserializeFromBase64<Dictionary<string, object>>(_propertyString);
            }
        }
        _logs = KDJsonConverterHelper.Deserialize<Collection<ComputeLog>>(_logString);
    }
    else   // 老模式: 三个字段全部 BinaryFormatter
    {
        _context = SerializatonUtil.DeserializeFromBase64<Context>(_contextString);
        _properties = SerializatonUtil.DeserializeFromBase64<Dictionary<string, object>>(_propertyString);
        _logs = SerializatonUtil.DeserializeFromBase64<Collection<ComputeLog>>(_logString);
    }
    _executorType = Type.GetType(_executorTypeString);       // ExecutorTypeString 攻击者可控
}
```

**分析**：
- 9.1 把 6.2 的无条件 BinaryFormatter 改成了 JSON 优先 + `IsForbidComputeTaskCheck`（Common.config appSettings，默认 false）门控——默认配置下此 sink 关闭，JSON PoC 不经过它。
- `ComputeTaskConverter.ReadJson` 会在**反序列化阶段**调用本方法（早于强转），若开关打开则 `PropertyString` 即为直接 BF 注入点。

---

## 附 C：利用面/防御面总结

| 环节 | 状态 | 依据 |
|---|---|---|
| 顶层类型提示→任意实例化 | **敞开** | `GetInstType` 无白名单（③） |
| string→Type 还原 | **敞开** | `KDTypeJsonConverter` 默认注册（②） |
| ODP 赋值→反射调用任意公开方法 | **敞开** | `set_ObjectType→Refresh→InvokeMember`（⑥⑦） |
| 未认证可达 | **敞开** | `VerifyUserModule` RequireLogin=false（①） |
| 动态值→方法参数位 | **焊死** | `CopyTo` 原样拷贝 + binder 不转换 + ToString 无重写（⑦） |
| format=Binary | 9.1 拦 / 6.2 敞 | N002 内容拦截（附 A） |
| PropertyString→BF | 默认关 | `IsForbidComputeTaskCheck=false`（附 B） |

**检测指纹**：body 含 `___InstClassType__`；`ObjectDataProvider`/`XamlReader` AQN；响应为固定 cast 错误（成功签名）；format=Binary 请求。

**修复方向**：`GetInstType` 加程序集白名单（仅金蝶业务实体）；`KDTypeJsonConverter` 拒绝系统命名空间；SubmitTask 补登录校验；监控 `UploadFiles\*.aspx`。
