cmake_minimum_required(VERSION 3.20)
project(uncharted_pc_coop LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Statically link the C/C++ runtime (/MT in Release) so uncharted_pc_coop.dll
# loads on a second PC even without the exact VC++ Redistributable installed.
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

include(FetchContent)
FetchContent_Declare(
  minhook
  GIT_REPOSITORY https://github.com/TsudaKageyu/minhook.git
  GIT_TAG v1.3.4
)
FetchContent_MakeAvailable(minhook)

if(NOT TARGET minhook)
  add_library(minhook STATIC
    ${minhook_SOURCE_DIR}/src/buffer.c
    ${minhook_SOURCE_DIR}/src/hook.c
    ${minhook_SOURCE_DIR}/src/trampoline.c
    ${minhook_SOURCE_DIR}/src/hde/hde64.c
  )
  target_include_directories(minhook
    PUBLIC ${minhook_SOURCE_DIR}/include
    PRIVATE ${minhook_SOURCE_DIR}/src
  )
endif()

add_library(uncharted_pc_coop SHARED
  src/dllmain.cpp
  src/hooks.cpp
  src/p2_puppet.cpp
  src/net_udp.cpp
)

target_include_directories(uncharted_pc_coop PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}/include
  ${minhook_SOURCE_DIR}/include
)

target_link_libraries(uncharted_pc_coop PRIVATE
  minhook
  ws2_32
)

set_target_properties(uncharted_pc_coop PROPERTIES
  OUTPUT_NAME "uncharted_pc_coop"
)
