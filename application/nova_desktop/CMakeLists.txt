cmake_minimum_required(VERSION 3.24)
project(NOVAReconX LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
include(FetchContent)
FetchContent_Declare(imgui GIT_REPOSITORY https://github.com/ocornut/imgui.git GIT_TAG docking)
FetchContent_Declare(json GIT_REPOSITORY https://github.com/nlohmann/json.git GIT_TAG v3.11.3)
FetchContent_MakeAvailable(imgui json)

add_library(imgui_core STATIC
  ${imgui_SOURCE_DIR}/imgui.cpp
  ${imgui_SOURCE_DIR}/imgui_draw.cpp
  ${imgui_SOURCE_DIR}/imgui_tables.cpp
  ${imgui_SOURCE_DIR}/imgui_widgets.cpp
  ${imgui_SOURCE_DIR}/imgui_demo.cpp)
target_include_directories(imgui_core PUBLIC ${imgui_SOURCE_DIR})

add_library(imgui_backends STATIC
  ${imgui_SOURCE_DIR}/backends/imgui_impl_win32.cpp
  ${imgui_SOURCE_DIR}/backends/imgui_impl_dx11.cpp)
target_include_directories(imgui_backends PUBLIC ${imgui_SOURCE_DIR} ${imgui_SOURCE_DIR}/backends)
target_link_libraries(imgui_backends PUBLIC imgui_core)

add_executable(NOVAReconX WIN32 src/main.cpp)
target_include_directories(NOVAReconX PRIVATE ${imgui_SOURCE_DIR} ${imgui_SOURCE_DIR}/backends)
target_link_libraries(NOVAReconX PRIVATE imgui_backends nlohmann_json::nlohmann_json d3d11 dxgi d3dcompiler winhttp)
target_compile_definitions(NOVAReconX PRIVATE UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX)
