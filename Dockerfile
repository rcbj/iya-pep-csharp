# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
# The 11.0 SDK compiles the net8.0 test project and does not ship the 8.0
# shared framework the test host runs. Copy that framework in beside 11.0.
FROM mcr.microsoft.com/dotnet/sdk:11.0 AS test
COPY --from=mcr.microsoft.com/dotnet/runtime:8.0 \
    /usr/share/dotnet/shared/Microsoft.NETCore.App \
    /usr/share/dotnet/shared/Microsoft.NETCore.App
WORKDIR /src
COPY . .
RUN dotnet test --nologo
