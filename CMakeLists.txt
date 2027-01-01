cmake_minimum_required(VERSION 3.20)
project(GDW-DPI CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# ★★★ 唯一需要按你机器修改的地方：Npcap SDK 的根目录 ★★★
# 该目录下应有 Include\pcap.h 和 Lib\x64\wpcap.lib
set(NPCAP_SDK_ROOT "C:/npcap-sdk" CACHE PATH "Npcap SDK 根目录")

if(NOT EXISTS "${NPCAP_SDK_ROOT}/Include/pcap.h")
    message(FATAL_ERROR "找不到 ${NPCAP_SDK_ROOT}/Include/pcap.h，请先安装 Npcap SDK 并修改 NPCAP_SDK_ROOT")
endif()

if(MSVC)
    # 源码含中文注释，显式指定 UTF-8，避免中文 Windows 上按 GBK 解析
    add_compile_options(/utf-8)
endif()

add_executable(main main.cpp)

target_include_directories(main PRIVATE "${NPCAP_SDK_ROOT}/Include")

# VS 默认生成 x64；若改成 32 位，把 Lib/x64 换成 Lib
target_link_directories(main PRIVATE "${NPCAP_SDK_ROOT}/Lib/x64")

# ws2_32 是 pcap 依赖的 Windows socket 库
target_link_libraries(main PRIVATE wpcap Packet ws2_32)

# profile 层的数据处理工具：按五元组整理 + 任意元排序筛选 + 各种指纹
# flowview.cpp 里 #include "../main.cpp" 复用解析器与指纹引擎，因此只编译这一个源文件
add_executable(flowview profile/flowview.cpp)
target_include_directories(flowview PRIVATE "${NPCAP_SDK_ROOT}/Include")
target_link_directories(flowview PRIVATE "${NPCAP_SDK_ROOT}/Lib/x64")
target_link_libraries(flowview PRIVATE wpcap Packet ws2_32)
