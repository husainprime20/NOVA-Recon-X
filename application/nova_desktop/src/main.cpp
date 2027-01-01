#include <windows.h>
#include <d3d11.h>
#include <winhttp.h>
#include <string>
#include <vector>
#include <array>
#include <optional>
#include <algorithm>
#include <chrono>
#include <thread>
#include <mutex>
#include <nlohmann/json.hpp>
#include "imgui.h"
#include "backends/imgui_impl_win32.h"
#include "backends/imgui_impl_dx11.h"

extern IMGUI_IMPL_API LRESULT WINAPI ImGui_ImplWin32_WndProcHandler(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam);
#pragma comment(lib, "d3d11.lib")
#pragma comment(lib, "dxgi.lib")
#pragma comment(lib, "d3dcompiler.lib")
#pragma comment(lib, "winhttp.lib")
using json = nlohmann::json;

static ID3D11Device* g_device{};
static ID3D11DeviceContext* g_context{};
static IDXGISwapChain* g_swap{};
static ID3D11RenderTargetView* g_target{};
static HWND g_hwnd{};
static std::string apiUrl = "http://127.0.0.1:8000";
static char apiKey[512]{};
static char targetInput[256]{};
static char referenceInput[256]{};
static char lookupId[128]{};
static char statusText[512] = "API not checked";
static char resultText[8192]{};
static bool busy = false;
static int page = 0;
static std::mutex stateMutex;

struct HttpResult { DWORD status{}; std::string body; std::string error; };

static std::wstring widen(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, nullptr, 0);
    std::wstring out(n > 0 ? n : 0, L'\0');
    if (n > 0) {
        MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, out.data(), n);
        out.resize(n - 1);
    }
    return out;
}

static HttpResult request(const std::wstring& method, const std::wstring& path, const std::string& body = {}) {
    HttpResult out;
    URL_COMPONENTS parts{sizeof(parts)};
    wchar_t host[256]{}, urlPath[1024]{};
    parts.lpszHostName = host; parts.dwHostNameLength = 255;
    parts.lpszUrlPath = urlPath; parts.dwUrlPathLength = 1023;
    auto full = widen(apiUrl + std::string(path.begin(), path.end()));
    if (!WinHttpCrackUrl(full.c_str(), 0, 0, &parts)) { out.error = "Invalid API URL"; return out; }
    HINTERNET session = WinHttpOpen(L"NOVA-Recon-X/2.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, nullptr, nullptr, 0);
    if (!session) { out.error = "WinHTTP initialization failed"; return out; }
    HINTERNET connect = WinHttpConnect(session, host, parts.nPort, 0);
    HINTERNET req = connect ? WinHttpOpenRequest(connect, method.c_str(), urlPath, nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, parts.nScheme == INTERNET_SCHEME_HTTPS ? WINHTTP_FLAG_SECURE : 0) : nullptr;
    std::wstring headers = L"Accept: application/json\r\nContent-Type: application/json\r\n";
    if (apiKey[0]) headers += L"X-NOVA-API-Key: " + widen(apiKey) + L"\r\n";
    BOOL sent = req && WinHttpSendRequest(req, headers.c_str(), (DWORD)-1L, body.empty() ? WINHTTP_NO_REQUEST_DATA : (LPVOID)body.data(), (DWORD)body.size(), (DWORD)body.size(), 0);
    if (sent && WinHttpReceiveResponse(req, nullptr)) {
        DWORD size = sizeof(out.status);
        WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &out.status, &size, WINHTTP_NO_HEADER_INDEX);
        DWORD available = 0;
        do {
            available = 0;
            if (!WinHttpQueryDataAvailable(req, &available) || !available) break;
            std::string chunk(available, '\0'); DWORD read = 0;
            if (!WinHttpReadData(req, chunk.data(), available, &read)) break;
            chunk.resize(read); out.body += chunk;
        } while (available);
    } else out.error = "Could not connect to NOVA API";
    if (req) WinHttpCloseHandle(req);
    if (connect) WinHttpCloseHandle(connect);
    WinHttpCloseHandle(session);
    return out;
}

static void setResult(const std::string& s) {
    std::scoped_lock lock(stateMutex);
    strncpy_s(resultText, s.c_str(), sizeof(resultText) - 1);
}
static void checkHealth() {
    busy = true;
    auto r = request(L"GET", L"/api/health");
    setResult(r.error.empty() ? r.body : r.error);
    std::scoped_lock lock(stateMutex);
    strncpy_s(statusText, r.status == 200 ? "API ONLINE" : (r.error.empty() ? "API UNAVAILABLE" : r.error.c_str()), sizeof(statusText)-1);
    busy = false;
}
static void launchAssessment() {
    if (!apiKey[0]) { setResult("Enter the NOVA API key in Connection settings."); return; }
    if (!targetInput[0] || strlen(referenceInput) < 3) { setResult("Target and authorization reference are required."); return; }
    busy = true;
    json payload = {{"target", targetInput}, {"authorization_confirmed", true}, {"authorization_reference", referenceInput}};
    auto r = request(L"POST", L"/api/assessments", payload.dump());
    setResult(r.error.empty() ? r.body : r.error);
    busy = false;
}
static void lookupAssessment() {
    if (!lookupId[0]) { setResult("Enter an assessment ID."); return; }
    busy = true;
    auto r = request(L"GET", widen("/api/assessments/" + std::string(lookupId)));
    setResult(r.error.empty() ? r.body : r.error);
    busy = false;
}

static void style() {
    auto& s = ImGui::GetStyle();
    s.WindowRounding = 12; s.ChildRounding = 6; s.FrameRounding = 4;
    s.PopupRounding = 6; s.ScrollbarRounding = 4; s.GrabRounding = 4;
    s.WindowPadding = ImVec2(14, 12); s.FramePadding = ImVec2(10, 6);
    s.ItemSpacing = ImVec2(8, 8); s.WindowBorderSize = 0; s.FrameBorderSize = 0;
    s.ChildBorderSize = 0; s.ScrollbarSize = 3;
    auto* c = s.Colors;
    const ImVec4 bg(0.078f,0.078f,0.090f,1.0f);
    const ImVec4 panel(0.094f,0.094f,0.110f,1.0f);
    const ImVec4 control(0.129f,0.129f,0.153f,1.0f);
    const ImVec4 accent(0.663f,0.502f,1.0f,1.0f);
    c[ImGuiCol_WindowBg] = bg;
    c[ImGuiCol_ChildBg] = panel;
    c[ImGuiCol_PopupBg] = ImVec4(.11f,.11f,.13f,1);
    c[ImGuiCol_Border] = ImVec4(.14f,.14f,.17f,.65f);
    c[ImGuiCol_FrameBg] = control;
    c[ImGuiCol_FrameBgHovered] = ImVec4(.17f,.17f,.20f,1);
    c[ImGuiCol_FrameBgActive] = ImVec4(.20f,.18f,.25f,1);
    c[ImGuiCol_Button] = ImVec4(accent.x,accent.y,accent.z,.13f);
    c[ImGuiCol_ButtonHovered] = ImVec4(accent.x,accent.y,accent.z,.23f);
    c[ImGuiCol_ButtonActive] = ImVec4(accent.x,accent.y,accent.z,.32f);
    c[ImGuiCol_Header] = ImVec4(accent.x,accent.y,accent.z,.13f);
    c[ImGuiCol_HeaderHovered] = ImVec4(accent.x,accent.y,accent.z,.20f);
    c[ImGuiCol_CheckMark] = accent;
    c[ImGuiCol_SliderGrab] = accent;
    c[ImGuiCol_SliderGrabActive] = ImVec4(.78f,.68f,1,1);
    c[ImGuiCol_Text] = ImVec4(.92f,.92f,.94f,1);
    c[ImGuiCol_TextDisabled] = ImVec4(.39f,.39f,.46f,1);
    c[ImGuiCol_TitleBg] = bg;
    c[ImGuiCol_TitleBgActive] = bg;
}
static bool createDevice(HWND hwnd) {
    DXGI_SWAP_CHAIN_DESC sd{}; sd.BufferCount=2; sd.BufferDesc.Format=DXGI_FORMAT_R8G8B8A8_UNORM;
    sd.BufferUsage=DXGI_USAGE_RENDER_TARGET_OUTPUT; sd.OutputWindow=hwnd; sd.SampleDesc.Count=1;
    sd.Windowed=TRUE; sd.SwapEffect=DXGI_SWAP_EFFECT_DISCARD;
    D3D_FEATURE_LEVEL level;
    return SUCCEEDED(D3D11CreateDeviceAndSwapChain(nullptr,D3D_DRIVER_TYPE_HARDWARE,nullptr,0,nullptr,0,D3D11_SDK_VERSION,&sd,&g_swap,&g_device,&level,&g_context));
}
static void createTarget() { ID3D11Texture2D* b{}; g_swap->GetBuffer(0,IID_PPV_ARGS(&b)); g_device->CreateRenderTargetView(b,nullptr,&g_target); b->Release(); }
static void cleanup() { if(g_target)g_target->Release(); if(g_swap)g_swap->Release(); if(g_context)g_context->Release(); if(g_device)g_device->Release(); }

static void render() {
    const ImVec2 display = ImGui::GetIO().DisplaySize;
    ImGui::SetNextWindowPos(ImVec2(0,0));
    ImGui::SetNextWindowSize(display);
    ImGui::Begin("NOVA_ROOT",nullptr,ImGuiWindowFlags_NoDecoration|ImGuiWindowFlags_NoMove|ImGuiWindowFlags_NoSavedSettings|ImGuiWindowFlags_NoBringToFrontOnFocus);
    const ImVec4 accent(0.663f,0.502f,1.0f,1.0f);

    // Velaris-inspired compact icon rail.
    ImGui::BeginChild("rail",ImVec2(76,0),false);
    ImGui::SetCursorPos(ImVec2(17,18));
    ImGui::PushStyleColor(ImGuiCol_Button,ImVec4(accent.x,accent.y,accent.z,.18f));
    ImGui::PushStyleColor(ImGuiCol_ButtonHovered,ImVec4(accent.x,accent.y,accent.z,.28f));
    ImGui::PushStyleColor(ImGuiCol_ButtonActive,ImVec4(accent.x,accent.y,accent.z,.36f));
    ImGui::PushStyleVar(ImGuiStyleVar_FrameRounding,22);
    ImGui::Button("N",ImVec2(42,42));
    ImGui::PopStyleVar(); ImGui::PopStyleColor(3);
    ImGui::SetCursorPosY(82);
    const char* glyphs[]={"O","A","R","C"};
    const char* tips[]={"Overview","New assessment","Assessment lookup","Connection"};
    for(int i=0;i<4;i++) {
        ImGui::SetCursorPosX(16);
        ImGui::PushID(i);
        if(ImGui::Selectable(glyphs[i],page==i,0,ImVec2(44,44))) page=i;
        if(ImGui::IsItemHovered()) ImGui::SetTooltip("%s",tips[i]);
        ImGui::PopID();
        ImGui::Spacing();
    }
    ImGui::SetCursorPos(ImVec2(18,display.y-46));
    ImGui::TextDisabled("2.0");
    ImGui::EndChild();
    ImGui::SameLine(0,0);

    ImGui::BeginChild("main_area",ImVec2(0,0),false);
    ImGui::SetCursorPos(ImVec2(22,18));
    ImGui::TextDisabled("N O V A   /   RECON X");
    ImGui::SameLine(ImGui::GetWindowWidth()-142);
    ImGui::TextColored(ImVec4(.35f,.78f,.48f,1),"%s",busy?"● RUNNING":"● READY");
    ImGui::SetCursorPosX(22);
    ImGui::TextDisabled("SECURITY INTELLIGENCE WORKSPACE");
    ImGui::SetCursorPosX(22);
    ImGui::Dummy(ImVec2(0,6));

    const float availW = ImGui::GetContentRegionAvail().x-44;
    auto heading = [](const char* title,const char* sub) {
        ImGui::Text("%s",title);
        if(sub && sub[0]) ImGui::TextDisabled("%s",sub);
        ImGui::Spacing();
    };
    auto beginCard = [](const char* id,float height) {
        ImGui::BeginChild(id,ImVec2(0,height),true,ImGuiWindowFlags_NoScrollbar);
    };

    if(page==0) {
        ImGui::SetCursorPosX(22);
        heading("Overview","Assessment control and intelligence at a glance.");
        ImGui::SetCursorPosX(22);
        ImGui::BeginChild("overview_grid",ImVec2(availW,118),false);
        ImGui::BeginChild("status_card",ImVec2(ImGui::GetContentRegionAvail().x*.49f,112),true);
        ImGui::TextDisabled("BACKEND STATUS"); ImGui::Spacing();
        ImGui::Text("%s",statusText);
        if(ImGui::Button("Test API",ImVec2(100,27))) std::thread(checkHealth).detach();
        ImGui::EndChild(); ImGui::SameLine();
        ImGui::BeginChild("assessment_card",ImVec2(0,112),true);
        ImGui::TextDisabled("ASSESSMENT"); ImGui::Spacing();
        ImGui::TextWrapped("Start a scoped assessment against an approved target.");
        if(ImGui::Button("New assessment",ImVec2(145,27))) page=1;
        ImGui::EndChild(); ImGui::EndChild();
        ImGui::SetCursorPosX(22);
        ImGui::TextDisabled("LATEST RESPONSE");
        ImGui::SetCursorPosX(22);
        ImGui::BeginChild("output",ImVec2(availW,ImGui::GetContentRegionAvail().y-16),true);
        { std::scoped_lock lock(stateMutex); ImGui::TextWrapped("%s",resultText[0]?resultText:"No response yet. API responses will appear here."); }
        ImGui::EndChild();
    } else if(page==1) {
        ImGui::SetCursorPosX(22); heading("New assessment","Only assess systems you own or have explicit permission to test.");
        ImGui::SetCursorPosX(22); beginCard("assessment_form",ImGui::GetContentRegionAvail().y-18);
        ImGui::TextDisabled("TARGET"); ImGui::SetNextItemWidth(-1); ImGui::InputText("##target",targetInput,sizeof(targetInput));
        ImGui::Spacing(); ImGui::TextDisabled("AUTHORIZATION REFERENCE"); ImGui::SetNextItemWidth(-1); ImGui::InputText("##reference",referenceInput,sizeof(referenceInput));
        ImGui::Spacing(); ImGui::TextDisabled("A reference to owner approval or an authorization ticket is required.");
        if(ImGui::Button("Launch assessment",ImVec2(170,34))) std::thread(launchAssessment).detach();
        ImGui::EndChild();
    } else if(page==2) {
        ImGui::SetCursorPosX(22); heading("Assessment lookup","Retrieve a previously created assessment by its ID.");
        ImGui::SetCursorPosX(22); beginCard("lookup_card",160);
        ImGui::TextDisabled("ASSESSMENT ID"); ImGui::SetNextItemWidth(-1); ImGui::InputText("##lookup",lookupId,sizeof(lookupId));
        if(ImGui::Button("Retrieve result",ImVec2(150,32))) std::thread(lookupAssessment).detach();
        ImGui::EndChild();
        ImGui::SetCursorPosX(22); ImGui::TextDisabled("RESPONSE");
        ImGui::SetCursorPosX(22); ImGui::BeginChild("lookup_output",ImVec2(availW,ImGui::GetContentRegionAvail().y-18),true);
        { std::scoped_lock lock(stateMutex); ImGui::TextWrapped("%s",resultText[0]?resultText:"No assessment loaded."); }
        ImGui::EndChild();
    } else {
        ImGui::SetCursorPosX(22); heading("Connection","Configure the authenticated NOVA API endpoint.");
        ImGui::SetCursorPosX(22); beginCard("connection_card",ImGui::GetContentRegionAvail().y-18);
        static char url[512]="http://127.0.0.1:8000";
        ImGui::TextDisabled("API BASE URL"); ImGui::SetNextItemWidth(-1); ImGui::InputText("##url",url,sizeof(url));
        ImGui::Spacing(); ImGui::TextDisabled("API KEY"); ImGui::SetNextItemWidth(-1); ImGui::InputText("##key",apiKey,sizeof(apiKey),ImGuiInputTextFlags_Password);
        ImGui::TextDisabled("The API key remains in memory and is not written to disk.");
        if(ImGui::Button("Save endpoint",ImVec2(140,32))) { apiUrl=url; setResult("Endpoint saved for this session. API key is memory-only."); }
        ImGui::SameLine(); if(ImGui::Button("Test connection",ImVec2(140,32))) std::thread(checkHealth).detach();
        ImGui::EndChild();
    }
    ImGui::EndChild();
    ImGui::End();
}

LRESULT WINAPI WndProc(HWND h,UINT m,WPARAM w,LPARAM l) {
    if(ImGui_ImplWin32_WndProcHandler(h,m,w,l)) return 1;
    if(m==WM_SIZE && g_device && w!=SIZE_MINIMIZED) { if(g_target){g_target->Release();g_target=nullptr;} g_swap->ResizeBuffers(0,LOWORD(l),HIWORD(l),DXGI_FORMAT_UNKNOWN,0); createTarget(); return 0; }
    if(m==WM_DESTROY){PostQuitMessage(0);return 0;} return DefWindowProcW(h,m,w,l);
}
int WINAPI wWinMain(HINSTANCE instance,HINSTANCE,LPWSTR,int) {
    WNDCLASSEXW wc{sizeof(wc),CS_CLASSDC,WndProc,0,0,instance,nullptr,nullptr,nullptr,nullptr,L"NOVAReconX",nullptr};
    RegisterClassExW(&wc); g_hwnd=CreateWindowW(wc.lpszClassName,L"NOVA Recon X — Workstation",WS_OVERLAPPEDWINDOW,100,100,1420,900,nullptr,nullptr,wc.hInstance,nullptr);
    if(!createDevice(g_hwnd)) { cleanup(); UnregisterClassW(wc.lpszClassName,wc.hInstance); return 1; }
    createTarget(); ShowWindow(g_hwnd,SW_SHOWDEFAULT); UpdateWindow(g_hwnd);
    IMGUI_CHECKVERSION(); ImGui::CreateContext(); ImGui::StyleColorsDark(); style();
    ImGui_ImplWin32_Init(g_hwnd); ImGui_ImplDX11_Init(g_device,g_context);
    MSG msg{}; while(msg.message!=WM_QUIT) { if(PeekMessageW(&msg,nullptr,0,0,PM_REMOVE)){TranslateMessage(&msg);DispatchMessageW(&msg);continue;}
        ImGui_ImplDX11_NewFrame(); ImGui_ImplWin32_NewFrame(); ImGui::NewFrame(); render(); ImGui::Render();
        const float clear[4]={.035f,.043f,.052f,1}; g_context->OMSetRenderTargets(1,&g_target,nullptr); g_context->ClearRenderTargetView(g_target,clear); ImGui_ImplDX11_RenderDrawData(ImGui::GetDrawData()); g_swap->Present(1,0);
    }
    ImGui_ImplDX11_Shutdown(); ImGui_ImplWin32_Shutdown(); ImGui::DestroyContext(); cleanup(); DestroyWindow(g_hwnd); UnregisterClassW(wc.lpszClassName,wc.hInstance); return 0;
}
