# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
FROM mcr.microsoft.com/dotnet/sdk:11.0 AS test
WORKDIR /src
COPY . .
RUN dotnet test --nologo
