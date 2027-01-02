#include <windows.h>
#include <d3d11.h>
#include <winhttp.h>
#include <dwmapi.h>
#include <string>
#include <vector>
#include <array>
#include <optional>
#include <algorithm>
#include <chrono>
#include <thread>
#include <mutex>
#include <atomic>
#include <cmath>
#include <cstring>
#include <nlohmann/json.hpp>
#include "imgui.h"
#include "backends/imgui_impl_win32.h"
#include "backends/imgui_impl_dx11.h"

extern IMGUI_IMPL_API LRESULT WINAPI ImGui_ImplWin32_WndProcHandler(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam);
#pragma comment(lib, "d3d11.lib")
#pragma comment(lib, "dxgi.lib")
#pragma comment(lib, "d3dcompiler.lib")
#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "dwmapi.lib")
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
static char statusText[512] = "NOT CONNECTED";
static char resultText[8192]{};
static std::atomic<bool> busy{false};
static int page = 0;
static std::mutex stateMutex;

namespace palette {
    constexpr ImVec4 bg       = {0.035f, 0.035f, 0.045f, 1.f};
    constexpr ImVec4 shell    = {0.055f, 0.055f, 0.070f, 1.f};
    constexpr ImVec4 panel    = {0.080f, 0.080f, 0.098f, 1.f};
    constexpr ImVec4 raised   = {0.105f, 0.105f, 0.128f, 1.f};
    constexpr ImVec4 control  = {0.125f, 0.125f, 0.150f, 1.f};
    constexpr ImVec4 accent   = {0.663f, 0.502f, 1.000f, 1.f};
    constexpr ImVec4 accent2  = {0.420f, 0.310f, 0.720f, 1.f};
    constexpr ImVec4 text     = {0.930f, 0.925f, 0.950f, 1.f};
    constexpr ImVec4 muted    = {0.430f, 0.425f, 0.490f, 1.f};
    constexpr ImVec4 mint     = {0.350f, 0.780f, 0.480f, 1.f};
    constexpr ImVec4 danger   = {0.850f, 0.330f, 0.370f, 1.f};
}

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
    HINTERNET session = WinHttpOpen(L"NOVA-Recon-X/2.1", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, nullptr, nullptr, 0);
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
    {
        std::scoped_lock lock(stateMutex);
        strncpy_s(statusText, r.status == 200 ? "ONLINE" : (r.error.empty() ? "UNAVAILABLE" : r.error.c_str()), sizeof(statusText)-1);
    }
    busy = false;
}
static void launchAssessment() {
    if (!apiKey[0]) { setResult("Enter the NOVA API key in Connection settings."); busy = false; return; }
    if (!targetInput[0] || strlen(referenceInput) < 3) { setResult("Target and authorization reference are required."); busy = false; return; }
    json payload = {{"target", targetInput}, {"authorization_confirmed", true}, {"authorization_reference", referenceInput}};
    auto r = request(L"POST", L"/api/assessments", payload.dump());
    setResult(r.error.empty() ? r.body : r.error);
    busy = false;
}
static void lookupAssessment() {
    if (!lookupId[0]) { setResult("Enter an assessment ID."); busy = false; return; }
    auto r = request(L"GET", widen("/api/assessments/" + std::string(lookupId)));
    setResult(r.error.empty() ? r.body : r.error);
    busy = false;
}

static void style() {
    auto& s = ImGui::GetStyle();
    s.WindowRounding = 0; s.ChildRounding = 10; s.FrameRounding = 7;
    s.PopupRounding = 8; s.ScrollbarRounding = 5; s.GrabRounding = 6;
    s.WindowPadding = ImVec2(0, 0); s.FramePadding = ImVec2(12, 8);
    s.ItemSpacing = ImVec2(10, 10); s.WindowBorderSize = 0;
    s.FrameBorderSize = 1; s.ChildBorderSize = 1; s.ScrollbarSize = 4;
    auto* c = s.Colors;
    c[ImGuiCol_WindowBg] = palette::bg;
    c[ImGuiCol_ChildBg] = palette::panel;
    c[ImGuiCol_PopupBg] = palette::raised;
    c[ImGuiCol_Border] = ImVec4(.19f,.18f,.23f,.62f);
    c[ImGuiCol_FrameBg] = palette::control;
    c[ImGuiCol_FrameBgHovered] = ImVec4(.17f,.16f,.21f,1);
    c[ImGuiCol_FrameBgActive] = ImVec4(.20f,.18f,.27f,1);\n    c[ImGuiCol_Border] = ImVec4(.30f,.26f,.38f,.55f);
    c[ImGuiCol_Button] = ImVec4(palette::accent.x,palette::accent.y,palette::accent.z,.16f);
    c[ImGuiCol_ButtonHovered] = ImVec4(palette::accent.x,palette::accent.y,palette::accent.z,.28f);
    c[ImGuiCol_ButtonActive] = ImVec4(palette::accent.x,palette::accent.y,palette::accent.z,.40f);
    c[ImGuiCol_Header] = ImVec4(palette::accent.x,palette::accent.y,palette::accent.z,.14f);
    c[ImGuiCol_HeaderHovered] = ImVec4(palette::accent.x,palette::accent.y,palette::accent.z,.23f);
    c[ImGuiCol_CheckMark] = palette::accent;
    c[ImGuiCol_SliderGrab] = palette::accent;
    c[ImGuiCol_SliderGrabActive] = ImVec4(.78f,.68f,1,1);
    c[ImGuiCol_Text] = palette::text;
    c[ImGuiCol_TextDisabled] = palette::muted;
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

static void drawIcon(ImDrawList* dl, ImVec2 c, int index, ImU32 col) {
    const float r=7.0f;
    if(index==0) { dl->AddRect(ImVec2(c.x-r,c.y-r),ImVec2(c.x+r,c.y+r),col,3,0,1.7f); dl->AddLine(ImVec2(c.x-r,c.y),ImVec2(c.x+r,c.y),col,1.4f); dl->AddLine(ImVec2(c.x,c.y-r),ImVec2(c.x,c.y+r),col,1.4f); }
    else if(index==1) { dl->AddCircle(c,r,col,24,1.8f); dl->AddLine(ImVec2(c.x-r-2,c.y),ImVec2(c.x+r+2,c.y),col,1.6f); dl->AddLine(ImVec2(c.x,c.y-r-2),ImVec2(c.x,c.y+r+2),col,1.6f); }
    else if(index==2) { dl->AddRect(ImVec2(c.x-r,c.y-r),ImVec2(c.x+r,c.y+r),col,2,0,1.6f); dl->AddLine(ImVec2(c.x-r+3,c.y-2),ImVec2(c.x+r-3,c.y-2),col,1.4f); dl->AddLine(ImVec2(c.x-r+3,c.y+3),ImVec2(c.x+2,c.y+3),col,1.4f); }
    else { dl->AddCircle(c,r,col,24,1.7f); dl->AddCircle(c,2.5f,col,12,1.5f); for(int i=0;i<8;i++){float a=i*0.785398f;dl->AddLine(ImVec2(c.x+cosf(a)*9,c.y+sinf(a)*9),ImVec2(c.x+cosf(a)*12,c.y+sinf(a)*12),col,1.4f);} }
}
static void cardStart(const char* id, ImVec2 size, ImVec4 color=palette::panel) {
    const ImVec2 pos = ImGui::GetCursorScreenPos();
    const ImVec2 actual = ImVec2(size.x <= 0 ? ImGui::GetContentRegionAvail().x : size.x,
                                 size.y <= 0 ? ImGui::GetContentRegionAvail().y : size.y);
    ImDrawList* parent = ImGui::GetWindowDrawList();
    parent->AddRectFilled(ImVec2(pos.x-1,pos.y+3),ImVec2(pos.x+actual.x+1,pos.y+actual.y+5),IM_COL32(0,0,0,54),12.f);
    parent->AddRectFilled(ImVec2(pos.x-1,pos.y-1),ImVec2(pos.x+actual.x+1,pos.y+actual.y+1),IM_COL32(150,111,220,12),12.f);
    ImGui::PushStyleColor(ImGuiCol_ChildBg,ImVec4(color.x,color.y,color.z,.94f));
    ImGui::PushStyleVar(ImGuiStyleVar_ChildRounding,12);
    ImGui::BeginChild(id,size,true,ImGuiWindowFlags_NoScrollbar);
    ImDrawList* panel = ImGui::GetWindowDrawList();
    const ImVec2 p = ImGui::GetWindowPos();
    const ImVec2 s = ImGui::GetWindowSize();
    panel->AddRect(p,ImVec2(p.x+s.x,p.y+s.y),IM_COL32(160,130,210,42),12.f,0,1.f);
    panel->AddLine(ImVec2(p.x+14,p.y+1),ImVec2(p.x+s.x-14,p.y+1),IM_COL32(190,160,240,28),1.f);
}
static void cardEnd() { ImGui::EndChild(); ImGui::PopStyleVar(); ImGui::PopStyleColor(); }
static void sectionLabel(const char* value) {
    ImGui::TextColored(palette::muted,"%s",value);
}
static void primaryButton(const char* label, ImVec2 size) {
    ImGui::PushStyleColor(ImGuiCol_Button,ImVec4(palette::accent.x,palette::accent.y,palette::accent.z,.92f));
    ImGui::PushStyleColor(ImGuiCol_ButtonHovered,ImVec4(.75f,.61f,1.f,1.f));
    ImGui::PushStyleColor(ImGuiCol_Text,ImVec4(.07f,.05f,.10f,1.f));
    ImGui::Button(label,size);
    ImGui::PopStyleColor(3);
}

static void render() {
    const ImVec2 display=ImGui::GetIO().DisplaySize;
    ImGui::SetNextWindowPos(ImVec2(0,0)); ImGui::SetNextWindowSize(display);
    ImGui::Begin("NOVA_ROOT",nullptr,ImGuiWindowFlags_NoDecoration|ImGuiWindowFlags_NoMove|ImGuiWindowFlags_NoSavedSettings|ImGuiWindowFlags_NoBringToFrontOnFocus);
    ImDrawList* root=ImGui::GetWindowDrawList();
    root->AddRectFilledMultiColor(ImVec2(0,0),display,IM_COL32(13,12,18,255),IM_COL32(13,12,18,255),IM_COL32(8,8,12,255),IM_COL32(8,8,12,255));
    // Velaris-inspired atmospheric backdrop: layered violet smoke ribbons and soft bloom.
    root->AddCircleFilled(ImVec2(display.x*.78f,display.y*.10f),display.y*.42f,IM_COL32(119,78,190,22),96);
    root->AddCircleFilled(ImVec2(display.x*.94f,display.y*.28f),display.y*.25f,IM_COL32(154,119,222,14),72);
    root->AddCircleFilled(ImVec2(display.x*.18f,display.y*.82f),display.y*.34f,IM_COL32(92,62,148,12),72);
    for (int layer=0; layer<7; ++layer) {
        const float y = display.y*(.075f + layer*.018f);
        const float sway = sinf((float)ImGui::GetTime()*.18f + layer*.7f)*display.x*.012f;
        const ImU32 haze = IM_COL32(154,128,205, (int)(9 + (6-layer)*1.4f));
        root->AddBezierCubic(ImVec2(-30,y+18),ImVec2(display.x*.25f+sway,y-55-layer*4),ImVec2(display.x*.67f-sway,y+70+layer*5),ImVec2(display.x+35,y-8),haze, 17.f-layer*1.5f);
        root->AddBezierCubic(ImVec2(-20,y+25),ImVec2(display.x*.32f-sway,y-30),ImVec2(display.x*.72f+sway,y+55),ImVec2(display.x+25,y+4),IM_COL32(205,190,230,8), 5.f);
    }

    const float railW=78.f;
    ImGui::BeginChild("navigation_rail",ImVec2(railW,0),false);
    ImDrawList* rail=ImGui::GetWindowDrawList();
    ImVec2 railPos=ImGui::GetWindowPos(); ImVec2 railSize=ImGui::GetWindowSize();
    rail->AddRectFilled(railPos,ImVec2(railPos.x+railSize.x,railPos.y+railSize.y),IM_COL32(18,17,24,245));
    ImGui::SetCursorPos(ImVec2(17,18));
    ImGui::PushStyleColor(ImGuiCol_Button,ImVec4(palette::accent.x,palette::accent.y,palette::accent.z,.20f));
    ImGui::PushStyleVar(ImGuiStyleVar_FrameRounding,22);
    ImGui::Button("N",ImVec2(44,44));
    ImGui::PopStyleVar(); ImGui::PopStyleColor();
    ImGui::SetCursorPosY(92);
    const char* navNames[]={"Overview","Assess","Results","Connection"};
    for(int i=0;i<4;i++){
        ImVec2 p=ImGui::GetCursorScreenPos();
        ImGui::InvisibleButton(navNames[i],ImVec2(railW,54));
        bool hovered=ImGui::IsItemHovered();
        bool selected=page==i;
        float t=selected?1.f:(hovered?.45f:0.f);
        if(selected) rail->AddRectFilled(ImVec2(p.x+13,p.y+2),ImVec2(p.x+65,p.y+52),IM_COL32(116,82,183,52),11);
        ImU32 col=ImGui::GetColorU32(selected?palette::accent:(hovered?palette::text:palette::muted));
        drawIcon(rail,ImVec2(p.x+39,p.y+22),i,col);
        if(selected) rail->AddRectFilled(ImVec2(p.x+4,p.y+15),ImVec2(p.x+7,p.y+39),ImGui::GetColorU32(palette::accent),2);
        if(hovered) ImGui::SetTooltip("%s",navNames[i]);
        if(ImGui::IsItemClicked()) page=i;
        ImGui::SetCursorPosY(ImGui::GetCursorPosY()+7);
    }
    ImGui::SetCursorPos(ImVec2(25,display.y-42));
    ImGui::TextDisabled("2.1");
    ImGui::EndChild();
    ImGui::SameLine(0,0);

    ImGui::BeginChild("workspace",ImVec2(0,0),false);
    const float w=ImGui::GetWindowWidth();
    ImGui::SetCursorPos(ImVec2(30,14));
    ImGui::TextColored(palette::muted,"N O V A   /   SECURITY INTELLIGENCE");
    ImGui::SameLine(w-205);
    ImGui::TextColored(busy?palette::accent:palette::mint,busy?"●  RUNNING":"●  SYSTEM READY");
    // Oversized outlined wordmark, matching the reference's editorial title treatment.
    ImDrawList* brand = ImGui::GetWindowDrawList();
    const ImVec2 brandPos = ImGui::GetCursorScreenPos();
    const char* word = "NOVA";
    ImFont* font = ImGui::GetFont();
    const float brandSize = std::clamp(display.y*.105f, 58.f, 92.f);
    const ImVec2 wordSize = font->CalcTextSizeA(brandSize, FLT_MAX, 0.f, word);
    const ImU32 outline = IM_COL32(226,220,242,205);
    for (int ox=-1; ox<=1; ++ox) for (int oy=-1; oy<=1; ++oy) {
        if (ox==0 && oy==0) continue;
        brand->AddText(font,brandSize,ImVec2(brandPos.x+30+ox*1.2f,brandPos.y+22+oy*1.2f),outline,word);
    }
    brand->AddText(font,brandSize,ImVec2(brandPos.x+30,brandPos.y+22),IM_COL32(28,25,37,255),word);
    brand->AddText(font,18.f,ImVec2(brandPos.x+35+wordSize.x,brandPos.y+brandSize*.58f),IM_COL32(169,128,255,255),"RECON X");
    ImGui::SetCursorPos(ImVec2(30,brandSize+48));

    if(page==0) {
        const float contentW=w-60;
        const float heroH=166;
        cardStart("hero",ImVec2(contentW,heroH),ImVec4(.085f,.073f,.115f,1));
        ImDrawList* dl=ImGui::GetWindowDrawList(); ImVec2 hp=ImGui::GetWindowPos(); ImVec2 hs=ImGui::GetWindowSize();
        dl->AddCircleFilled(ImVec2(hp.x+hs.x-85,hp.y+28),94,IM_COL32(126,83,190,24),56);
        dl->AddCircle(ImVec2(hp.x+hs.x-85,hp.y+28),70,IM_COL32(169,128,255,42),56,1.2f);
        ImGui::SetCursorPos(ImVec2(24,18));
        sectionLabel("NOVA RECON X  /  INTELLIGENCE PLATFORM");
        ImGui::SetCursorPosX(24);
        ImGui::PushFont(ImGui::GetFont());
        ImGui::TextColored(palette::text,"NOVA");
        ImGui::SameLine(0,10); ImGui::TextColored(palette::accent,"RECON X");
        ImGui::PopFont();
        ImGui::SetCursorPosX(24);
        ImGui::TextColored(ImVec4(.72f,.70f,.78f,1),"A focused workspace for authorized security assessments.");
        ImGui::SetCursorPos(ImVec2(24,112));
        if(ImGui::Button("＋   NEW ASSESSMENT",ImVec2(190,34))) page=1;
        ImGui::SameLine();
        ImGui::TextColored(palette::muted,"API-backed  •  Evidence-first  •  Auditable");
        cardEnd();

        ImGui::SetCursorPosY(ImGui::GetCursorPosY()+14);
        const float gap=12.f, statW=(contentW-gap*2)/3.f;
        cardStart("backend_status",ImVec2(statW,94));
        sectionLabel("BACKEND CONNECTION"); ImGui::Spacing();
        ImGui::TextColored(std::string(statusText)=="ONLINE"?palette::mint:palette::text,"●  %s",statusText);
        cardEnd(); ImGui::SameLine();
        cardStart("assessment_status",ImVec2(statW,94));
        sectionLabel("ASSESSMENT ENGINE"); ImGui::Spacing();
        ImGui::TextColored(palette::text,"READY"); ImGui::TextDisabled("Scoped execution");
        cardEnd(); ImGui::SameLine();
        cardStart("security_status",ImVec2(0,94));
        sectionLabel("SECURITY MODEL"); ImGui::Spacing();
        ImGui::TextColored(palette::text,"Authorization required"); ImGui::TextDisabled("API key stays in memory");
        cardEnd();

        ImGui::SetCursorPosY(ImGui::GetCursorPosY()+14);
        const float leftW=contentW*.47f;
        cardStart("quick_launch",ImVec2(leftW,ImGui::GetContentRegionAvail().y-16));
        sectionLabel("QUICK ACTION"); ImGui::Spacing();
        ImGui::Text("Start a new assessment");
        ImGui::TextDisabled("Define a target and provide an authorization reference.");
        ImGui::Dummy(ImVec2(0,8));
        if(ImGui::Button("Open assessment workspace",ImVec2(-1,34))) page=1;
        ImGui::Dummy(ImVec2(0,8));
        if(ImGui::Button("Test API connection",ImVec2(-1,30))) { if(!busy.exchange(true)) std::thread(checkHealth).detach(); }
        cardEnd(); ImGui::SameLine();
        cardStart("latest_output",ImVec2(0,ImGui::GetContentRegionAvail().y-16));
        sectionLabel("LATEST RESPONSE"); ImGui::Spacing();
        ImGui::BeginChild("response_text",ImVec2(0,ImGui::GetContentRegionAvail().y),false);
        { std::scoped_lock lock(stateMutex); ImGui::TextWrapped("%s",resultText[0]?resultText:"No API response yet. Connect to the backend to begin."); }
        ImGui::EndChild();
        cardEnd();
    } else if(page==1) {
        ImGui::Text("New assessment"); ImGui::TextDisabled("Only assess systems you own or have explicit permission to test.");
        ImGui::Dummy(ImVec2(0,12));
        cardStart("assessment_form",ImVec2(w-60,ImGui::GetContentRegionAvail().y-18));
        sectionLabel("TARGET"); ImGui::SetNextItemWidth(-1); ImGui::InputTextWithHint("##target","example.com or public IP",targetInput,sizeof(targetInput));
        ImGui::Dummy(ImVec2(0,10));
        sectionLabel("AUTHORIZATION REFERENCE"); ImGui::SetNextItemWidth(-1); ImGui::InputTextWithHint("##reference","Owner approval / ticket reference",referenceInput,sizeof(referenceInput));
        ImGui::TextDisabled("A valid authorization reference is required before execution.");
        ImGui::Dummy(ImVec2(0,12));
        if(ImGui::Button(busy?"ASSESSMENT RUNNING...":"LAUNCH AUTHORIZED ASSESSMENT",ImVec2(250,38)) && !busy.exchange(true)) std::thread(launchAssessment).detach();
        ImGui::Dummy(ImVec2(16,16)); sectionLabel("ENGINE RESPONSE");
        ImGui::BeginChild("assessment_response",ImVec2(-1,ImGui::GetContentRegionAvail().y-8),false);
        { std::scoped_lock lock(stateMutex); ImGui::TextWrapped("%s",resultText[0]?resultText:"Assessment output will appear here."); }
        ImGui::EndChild();
        cardEnd();
    } else if(page==2) {
        ImGui::Text("Assessment results"); ImGui::TextDisabled("Retrieve a previously created assessment by its ID.");
        ImGui::Dummy(ImVec2(0,12));
        cardStart("lookup_form",ImVec2(w-60,150));
        sectionLabel("ASSESSMENT ID"); ImGui::SetNextItemWidth(-1); ImGui::InputTextWithHint("##lookup","Paste assessment ID",lookupId,sizeof(lookupId));
        ImGui::Dummy(ImVec2(6,6));
        if(ImGui::Button("RETRIEVE RESULT",ImVec2(180,36)) && !busy.exchange(true)) std::thread(lookupAssessment).detach();
        cardEnd();
        ImGui::Dummy(ImVec2(0,14));
        cardStart("lookup_output",ImVec2(w-60,ImGui::GetContentRegionAvail().y-18));
        sectionLabel("RESULT PAYLOAD"); ImGui::Spacing();
        ImGui::BeginChild("lookup_text",ImVec2(-1,-1),false);
        { std::scoped_lock lock(stateMutex); ImGui::TextWrapped("%s",resultText[0]?resultText:"No assessment loaded."); }
        ImGui::EndChild();
        cardEnd();
    } else {
        ImGui::Text("Connection"); ImGui::TextDisabled("Configure the authenticated NOVA API endpoint.");
        ImGui::Dummy(ImVec2(0,12));
        cardStart("connection_card",ImVec2(w-60,ImGui::GetContentRegionAvail().y-18));
        sectionLabel("API BASE URL"); static char url[512]="http://127.0.0.1:8000";
        ImGui::SetNextItemWidth(-1); ImGui::InputText("##url",url,sizeof(url));
        ImGui::Dummy(ImVec2(0,12));
        sectionLabel("NOVA API KEY"); ImGui::SetNextItemWidth(-1); ImGui::InputText("##key",apiKey,sizeof(apiKey),ImGuiInputTextFlags_Password);
        ImGui::TextDisabled("The API key remains in memory and is never written to disk.");
        ImGui::Dummy(ImVec2(0,14));
        if(ImGui::Button("SAVE ENDPOINT",ImVec2(150,36))) { apiUrl=url; setResult("Endpoint saved for this session. API key remains memory-only."); }
        ImGui::SameLine();
        if(ImGui::Button("TEST CONNECTION",ImVec2(160,36)) && !busy.exchange(true)) std::thread(checkHealth).detach();
        ImGui::Dummy(ImVec2(0,16));
        sectionLabel("CONNECTION STATUS");
        ImGui::TextColored(std::string(statusText)=="ONLINE"?palette::mint:palette::muted,"●  %s",statusText);
        ImGui::Dummy(ImVec2(0,12));
        ImGui::BeginChild("connection_output",ImVec2(-1,ImGui::GetContentRegionAvail().y-8),false);
        { std::scoped_lock lock(stateMutex); ImGui::TextWrapped("%s",resultText[0]?resultText:"Connection diagnostics will appear here."); }
        ImGui::EndChild();
        cardEnd();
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
    BOOL dark=TRUE; DwmSetWindowAttribute(g_hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, &dark, sizeof(dark));
    IMGUI_CHECKVERSION(); ImGui::CreateContext(); ImGui::StyleColorsDark(); style();
    ImGui_ImplWin32_Init(g_hwnd); ImGui_ImplDX11_Init(g_device,g_context);
    MSG msg{}; while(msg.message!=WM_QUIT) { if(PeekMessageW(&msg,nullptr,0,0,PM_REMOVE)){TranslateMessage(&msg);DispatchMessageW(&msg);continue;}
        ImGui_ImplDX11_NewFrame(); ImGui_ImplWin32_NewFrame(); ImGui::NewFrame(); render(); ImGui::Render();
        const float clear[4]={.035f,.035f,.045f,1}; g_context->OMSetRenderTargets(1,&g_target,nullptr); g_context->ClearRenderTargetView(g_target,clear); ImGui_ImplDX11_RenderDrawData(ImGui::GetDrawData()); g_swap->Present(1,0);
    }
    ImGui_ImplDX11_Shutdown(); ImGui_ImplWin32_Shutdown(); ImGui::DestroyContext(); cleanup(); DestroyWindow(g_hwnd); UnregisterClassW(wc.lpszClassName,wc.hInstance); return 0;
}
