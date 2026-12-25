# Switch RAM Search (Noexes / Emu)
![DeviceTag](https://img.shields.io/badge/Device-Switch-red.svg) [![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/) ![License](https://img.shields.io/badge/License-GPLv3-blue.svg) ![Github latest downloads](https://img.shields.io/github/downloads/Ruimusume/SwitchRAM-Search/total.svg)<br>

**同系列软件：[Switch Cheats Table（Noexes/sys-botbase/Emu）](https://github.com/Ruimusume/SwitchCheats-Table)**

用 Python + tkinter 写的 Windows 客户端；<br>
通过 **[Noexes](https://github.com/tomvita/Noexes)** 的 TCP 端口直连 Switch，同时也支持模拟器GDB方式直连；<br>
在 PC 上完成「数值搜索 → 找指针 → 生成金手指」这一整套流程，交互尽量贴近 [Cheat Engine](https://github.com/cheat-engine/cheat-engine/) / Breeze Studio；<br>
单文件、零第三方依赖。
<div align="center"><img src="https://github.com/Ruimusume/SwitchRAM-Search/blob/main/LOGO_pink.png?raw=true" /></div><br>

> [!CAUTION]
结合了[Noexes](https://github.com/tomvita/Noexes)、[PointerSearcher-SE](https://github.com/tomvita/PointerSearcher-SE)、[Breeze Studio](https://github.com/tomvita/Breeze-Studio)的工具特征；<br>
当然这些工具全是[tomvita](https://github.com/tomvita)这位开发者的功劳；<br>
我只是习惯了JNoexsClient.jar的使用习惯才做的这个工具；<br>
这款工具集合了我做金手指代码会用上的一些功能习惯，一个客户端解决了全部会用上的功能；<br>

**Switch RAM Search会比JNoexsClient.jar更加快速稳定精确**

<div align="center"><img src="https://github.com/Ruimusume/SwitchRAM-Search/blob/main/Switch%20RAM%20Search.png?raw=true" /></div>

# 使用方法
### Swtich主机
0.可破解Switch主机；<br>
1.解压054e4f4558454000文件放入大气层文件夹里；<br>
2.重启Switch主机；<br>
2.填入Switch连接的IP地址 连接 即可；<br>
### 模拟器
1.设置模拟器GDB端口为6543；<br>
2.打开工具 点 连接模拟器；<br>
3.打开模拟器加载游戏即可；<br>
※适用全yuzu能开启GDB的分支，Eden、Lichii、Eglantine，不支持Ryujinx相关分支；<br>
**[部分疑难解答](https://github.com/Ruimusume/SwitchRAM-Search/wiki)**

## 置顶功能
支持表达式地址计算；``[[main+xxxxxxxx]+xx & heap+xxxxxxxx & alias+xxxxxxxx``<br>
支持暂停/继续游戏；<br>
自带进制换算工具，包含10进制转16进制，单浮点双浮点；<br>

## 数值搜索
支持选择内存范围进行搜索；<br>
支持1字节、2字节、4字节、8字节、单浮点、双浮点长度；<br>
支持CE一样的条件筛选；<br>
支持结果列表修改数值；<br>
结果列表支持结果地址数值刷新；<br>
支持结果右键复制地址、跳转地址、添加监视列表、寻找指针、制作金手指、删除结果；<br>

## 内存查看
支持表达式填入跳转地址；<br>
支持内存数值读取和修改；<br>
支持内存刷新查阅内存变化；<br>
支持选择内存范围数值查阅；<br>
支持独立大字体内存查看窗口；<br>
支持HEX查找范围搜索；<br>
支持结果右键复制地址、跳转地址、监视列表、读写追踪、指针搜索、制作金手指、删除结果；<br>

## 监视列表
支持添加表达式地址；<br>
支持导入导出地址列表；<br>
支持刷新地址数值；<br>
支持修改数值；<br>
支持切换字节类型；<br>
支持结果右键复制地址、跳转地址、监视列表、读写追踪、指针搜索、制作金手指、删除结果；<br>

## 指针扫描
支持落地刷新验证；<br>
无效地址筛选；<br>
逐层候选功能；<br>
历史搜索记录复查；<br>
控制结果数量；<br>
结果导入导出；<br>

## 金手指
支持表达式地址转大气层用金手指格式；<br>
支持ASM金手指代码格式；<br>
支持导入导出金手指文件；<br>
支持金手指文件开启关闭验证；<br>
支持金手指格式解读；<br>

## 读写追踪视
模拟器用功能，不适用Swtich实机；<br>
可直接做ASM钩子金手指；<br>

## 代码调试
寄存器查看；<br>
支持AOB相关功能；<br>
可直接做ASM钩子金手指；<br>

## ASM 更新
支持新旧版本ASM类型金手指更新；<br>
支持新版本直连实机 & 模拟器获得Main；<br>
支持main+表达式直接出结果；<br>

# py运行所需库
反汇编：钩子、金手指指令解读、代码调试显示指令<br>
``py -3 -m pip install capstone``<br>
<br>
汇编：生成 / 写入指令（做钩子要用）<br>
``py -3 -m pip install keystone-engine``<br>
<br>
ASM 更新页<br>
``py -3 -m pip install cryptography``<br>
``py -3 -m pip install pycryptodome``<br>
``py -3 -m pip install zstandard``<br>
``py -3 -m pip install chardet``<br>
``py -3 -m pip install nsz``<br>
<br>
UI相关<br>
``pip install Pillow``<br>

## 文件结构
```
NxSearch.pyw        主程序（单文件）
config.json         配置：IP、窗口位置、指针参数
ptr/<TID>.txt       指针搜索历史，每个游戏一份
img/app.ico         图标
img/app.png         关于页图标
img/img.png         关于页头像
```

## 致谢

这个工具是站在别人肩膀上做出来的，特别感谢：

- **[tomvita](https://github.com/tomvita)** — Breeze / Breeze Studio / EdiZon SE / Noexes fork 的作者。
  本项目的指针搜索思路（jump back、按层回溯、Offset Num / Range / last_range）、金手指代码格式、
  PC 端与脚本化的交互方式，都直接受他这些工具的启发；
  `breeze_studio` 里的 Python 实现也是我重要的对照资料。
- **[mdbell](https://github.com/mdbell)** — JNoExsClient / Noexes 原作者。本项目的协议实现（READ / QUERY_MULTI / 0x19 DumpPtr 等）
  来自对其开源客户端与服务端源码的阅读和真机抓包验证。
- **[Takumi4685](https://github.com/Takumi4685)** — PointerSearcher 指针回溯算法的工程参考。
- **Atmosphere / dmnt** 团队与文档：[金手指代码类型表](https://github.com/Atmosphere-NX/Atmosphere/blob/master/docs/features/cheats.md)、cheat 加载流程等。
- **[zzpong](https://github.com/zzpong)** — Interactive-ASM-Cheats-Updater的作者。
  对ASM类型金手指更新对应新游戏版本的工具。
