# The same shop in ASP.NET Core.
FROM mcr.microsoft.com/dotnet/sdk:8.0
COPY dotnet /sdk
COPY testapps/dotnet /app
WORKDIR /app
RUN dotnet publish -c Release -o /out -v quiet --nologo shop.csproj
WORKDIR /out
ENV ASPNETCORE_HOSTINGSTARTUPASSEMBLIES=Kestiro.Protect DOTNET_CLI_TELEMETRY_OPTOUT=1
CMD ["dotnet", "shop.dll"]
