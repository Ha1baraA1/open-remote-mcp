# 自定义能力

[English](capabilities.md) · 简体中文

[首页](../README.zh-cn.md) · [快速上手](quickstart.zh-cn.md) · [部署与运维](operations.zh-cn.md) · [使用风险](safety.zh-cn.md)

`device_time` 让客户端查询设备时间，无需 Shell 权限。
Agent 运行 `/usr/bin/date`，客户端只能选择 UTC 或本地时间。

## 在设备上声明能力

在[快速上手](quickstart.zh-cn.md)的 Linux 设备 `workbench` 上，确认 `/usr/bin/date` 是 GNU 版本。
按 Ctrl+C 停止 Agent，保留当前终端和 `$demo` 变量。
把 `capabilities` 加到 `$demo/agent.json` 顶层，保留原配置。已有该数组时只追加新条目。

```json
{
  "capabilities": [
    {
      "name": "device_time",
      "summary": "Show the device clock in UTC or local time.",
      "executable": "/usr/bin/date",
      "params": {
        "utc": {"type": "boolean", "default": true}
      },
      "argv": [
        {"flag": "--utc", "param": "utc"},
        {"lit": "+%Y-%m-%d %H:%M:%S %z"}
      ],
      "max_timeout_seconds": 5,
      "require_approval": true
    }
  ]
}
```

`utc: true`（默认）对应 `date --utc`，`utc: false` 时省略 `--utc`。
包含空格的时间格式仍作为一个参数传给 `date`。

检查本地配置，无需设备令牌。

```bash
"$demo/agent" config check -config "$demo/agent.json" -skip-token -json
```

检查通过后，用原设备令牌[重新启动 Agent](quickstart.zh-cn.md#接入第一台设备)。
Agent 启动时加载能力定义，控制台无法修改。

## 授权并验证结果

等 `workbench` 上线，在「访问令牌」里创建短期个人访问令牌（PAT）。
设备只选 `workbench`，「自定义工具」只选 **`cap.device_time`**。
勾选 `run_capability` 会开放所选设备上现有和今后新增的全部能力。

客户端换用新 PAT，调用 `list_devices`。
`capabilities` 应包含 `device_time`，`ask` 应包含 `cap.device_time`。
调用 `get_device_context` 查看参数约束。

```json
{"device":"workbench","capabilities":["device_time"]}
```

调用 `submit_job` 提交后台作业，客户端断开后仍可等待审批。
工具名填 `run_capability`，`capability` 填不带前缀的 `device_time`。

```json
{
  "device": "workbench",
  "tool": "run_capability",
  "arguments": {
    "capability": "device_time",
    "arguments": {"utc": true}
  },
  "timeout_seconds": 5,
  "wait_seconds": 0
}
```

1. 确认 `job.status` 为 `pending_approval`，记下 `job.job_id`。
2. 在「待审批」里核对设备、能力和 `utc` 的值，点击「批准本次调用」。
3. 用同一枚 PAT 调用 `get_job`，传入 `job_id` 和 `include_result: true`。
   等 `job.status` 变为 `succeeded`，`job.result.value.stdout` 应显示当前 UTC 时间和时区偏移 `+0000`。

验证后吊销测试 PAT。要移除这项能力，从 `agent.json` 删除对应条目并重启 Agent。

## 改成自己的操作

Agent 把 `argv` 直接传给程序，不做 Shell 展开。
程序使用 Agent 账号的权限，不受 `files.allowed_roots` 限制。
可执行文件和 `protected_paths` 中的文件须放在工作区和允许访问的根目录之外。

| 输入 | 声明方式 | `argv` 条目示例 |
| --- | --- | --- |
| 固定参数 | 无须声明参数 | `{"lit":"status"}` |
| 字符串位置参数 | 用 `enum` 或 `pattern` 限制取值 | `{"param":"profile"}` |
| 整数选项 | 同时设置 `min` 和 `max` | `{"flag":"--lines","param":"lines","join":"="}` |
| 布尔开关 | 仅在值为真时传入开关 | `{"flag":"--utc","param":"utc"}` |

`required: true` 和 `default` 只能选其一。都省略时参数可选。
能力只使用设备策略，默认值为 `ask`。即使策略允许自动执行，`require_approval: true` 仍要求人工批准。

遇到 `approval_context_changed`，先检查能力定义、可执行文件和受保护文件的变动，再重启 Agent、重新获取参数约束并申请审批。
