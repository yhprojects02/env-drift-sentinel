FROM mcr.microsoft.com/dotnet/sdk:8.0 AS build
WORKDIR /src

COPY EnvDriftSentinel.csproj ./
RUN dotnet restore EnvDriftSentinel.csproj

COPY src/ ./src/
COPY migrations/ ./migrations/
COPY wwwroot/ ./wwwroot/
RUN dotnet publish EnvDriftSentinel.csproj -c Release -o /app/publish --no-restore

FROM mcr.microsoft.com/dotnet/aspnet:8.0 AS runtime
WORKDIR /app

COPY --from=build /app/publish ./
COPY migrations/ ./migrations/
COPY wwwroot/ ./wwwroot/

ENV PORT=8080
ENV ASPNETCORE_ENVIRONMENT=Production
EXPOSE 8080

ENTRYPOINT ["dotnet", "EnvDriftSentinel.dll"]
