# 美的局域网空调插件的实现依据

## 当前代码

- 重写了 `internal/midea/protocol.go` 和 `protocol_test.go`，增加 `session.go`、`airconditioner.go` 和 `interop_test.go`。旧协议实现及其测试向量不再用于当前版本。
- 依据为 ThingsPanel 自有的 Go 驱动接口、`driver_test.go` 合成设备、`live/sim.go`、既有表单和遥测约定。通过本地合成会话核对状态查询、设备类型、温度和其他位字段。既有接入点、设备号、超时设置和固定 V2 或 V3 的配置方式保持不变。
- 运行时、表单转换和绑定协调与 [ThingsPanel 自有运行时基线](https://github.com/ThingsPanel/thingspanel-plugin-can-dbc/tree/f6933355cb49ebadbe64952b52bd97b41d035aec) 的差异为插件标识。第三方依赖保留原许可。历史 SDK v1.1.0 模块归档不含 LICENSE，未改动该归档。
- [历史移植与样本声明](https://github.com/ThingsPanel/thingspanel-plugin-midea-lan/blob/ac3df7a6328ed684a92e99b55013e0c4b05edfc5/NOTICE) 适用于旧版源码和对应二进制，其许可不变。

## 互操作验证

使用 [msmart-ng 2026.11.1](https://pypi.org/project/msmart-ng/2026.11.1/) 的 Python 接口核对公开 V2 协议常量和报文格式，保留[该库的 MIT 许可与作者声明](LICENSE-msmart-ng.md)。未复制库实现，插件运行和 Go 测试不依赖 Python 包。

- `interop_test.go` 保存自建测试设备 7711223344 的合成报文。先用兼容库封装状态查询，再用 32 字节合成会话和序号 2 封装 V3 请求。Go 测试分别断言两个版本的解码结果、设备身份、逐字节变异和截断拒绝。
- 反向用该库读取本项目生成的 V2 状态查询和 V3 响应，分别核对原始查询及内层 V2 报文。验证只涉及本地合成数据，无云登录、设备凭据提取或真实设备操作。
- TCP 模拟器可设 `MIDEA_SIM_HOST=127.0.0.1` 和 `MIDEA_SIM_PORT=0` 在回环地址选择空闲端口。默认容器内监听地址与端口保持不变。连接测试覆盖 V2 分片读取，V3 使用本地测试服务验证握手和认证失败。

```sh
GOMAXPROCS=2 GOPROXY=off go test -count=1 ./...
GOMAXPROCS=2 GOPROXY=off go vet ./...
```

上述验证不覆盖实体空调、平台安装或生产遥测。
