# artifact-promotion-registry

制品库的元数据索引：按有序阶段管理摘要、标签、证明记录与审计日志。库只处理
元数据，不保存制品内容，也不做内容块的垃圾回收——那是另一个问题。它同样
从不保存证明的载荷，载荷可能含有签名材料。

```go
reg, err := registry.New(registry.Config{
    Path:  "registry.log",          // 省略则仅内存
    Clock: clock,                   // 唯一时间来源
    Stages: []registry.StagePolicy{
        {Name: "dev", Retention: 24 * time.Hour},
        {Name: "staging", Immutable: true,
         RequiredAttestations: []string{"scan", "sbom"},
         AttestationValidity:  72 * time.Hour,
         Retention:            24 * time.Hour},
        {Name: "prod", Immutable: true, Retention: 0}, // 0 = 从不清理
    },
})
defer reg.Close()
```

## 操作

| 方法 | 含义 |
| --- | --- |
| `Register(digest, tag, children)` | 在入口阶段（示例中的 dev）登记摘要，可选打标签。`children` 非空时表示多架构索引，子摘要随同一条日志记录一起可见。幂等：无变化时不写记录。 |
| `Attest(digest, kind, attester, issuedAt)` | 为摘要登记一种证明的元数据——证明者、种类、签发时间。没有载荷参数。 |
| `Promote(from, to, digest, tag)` | 晋级到相邻的下一阶段，可带目标标签。索引的子摘要在同一次操作中一起晋级。 |
| `SetTag(stage, tag, digest)` | 设置标签。可变阶段可移动；不可变阶段只能幂等地重复指向同一摘要。 |
| `DeleteTag(stage, tag)` | 可变阶段删除标签；不可变阶段执行退役，留下永久墓碑并写审计记录。 |
| `Prune(stage)` | 清理某阶段中无引用且已过保留期的摘要，返回被移除的摘要。 |
| `View() / StageDigest() / HasTag() / IsRetired() / Audit()` | 只读查询。 |

## 关键语义

- **不可变**：staging/prod 的标签一旦指向某摘要就不能改指别的摘要，返回
  `ErrTagImmutable`；重复设为同一摘要是成功且不写记录。删除即退役，之后该
  标签名永久不可用，返回 `ErrTagRetired`（与 `ErrTagImmutable` 不同）。
  dev 阶段删除标签不留墓碑。
- **晋级**：只能在相邻阶段之间（`ErrStageNotAdjacent`）。摘要必须仍是来源阶段的
  引用目标；登记后从未打标签、也未作为索引子摘要的摘要，作为来源是合法的，
  但曾经被引用、后来掉光所有引用的保留记录不算（`ErrDigestNotInSource`）。
- **门禁**：按目标阶段策略检查每种要求的证明是否**存在且未过期**。同种取签发
  时间最新的一份；签发时间加有效期**严格大于**当前时刻才算有效，恰好在有效期
  那一刻即视为过期。失败返回 `*GateError`（`errors.Is(err, ErrGateFailed)`），
  其中逐条列出摘要、种类与原因。
- **索引晋级是全有或全无**：门禁对索引与每个子摘要分别判定，任一不通过整体失败、
  不留任何记录；子摘要不继承索引的证明。
- **清理**：同时满足四条才移除——该阶段无标签引用、无同阶段索引引用、自变为无
  引用起已满保留时长（恰好满足即可）、从未被晋级到后续阶段。晋级过的记录永远
  保留在来源阶段以维持溯源。移除索引不会级联：子摘要在此刻才失去索引引用，
  其保留时钟从这一刻起算，只能由下一次清理带走。

## 日志与崩溃恢复

日志首行为 `ARTIFACT-REGISTRY 1`，之后每条记录是一行 JSON 加制表符加
CRC32（IEEE，8 位小写十六进制）。写入先落盘再生效。读取时遇到 CRC 不匹配、
JSON 不合法或缺少行尾换行的记录即停止，之前的记录有效；因此在任意字节位置
截断日志后重开，状态恰好等于只执行了完整记录的状态。版本高于当前时返回
`ErrVersionTooHigh`，不修改文件。打开日志从不重写它；损坏的尾部在下一次追加
时才被截掉。

## 测试

```sh
go test ./...
go test -race ./...
```

离线测试覆盖：有效期边界（第 259199 秒与第 259200 秒）、索引子摘要缺证明时的
整体失败、退役后重用、清理边界与不级联、日志逐字节截断重放、CRC 损坏、版本
过高、以及用同步栅栏复现的两类并发场景。

详见 [DESIGN.md](DESIGN.md)，其中记录了两个取舍：晋级记录在来源阶段永久保留，
以及子摘要不继承索引证明。
