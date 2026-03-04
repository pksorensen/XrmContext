module internal DG.XrmContext.CrmAuth

open System
open System.IO
open System.Threading.Tasks
open Microsoft.Xrm.Sdk
open Microsoft.PowerPlatform.Dataverse.Client
open Microsoft.Identity.Client
open Microsoft.Identity.Client.Extensions.Msal

/// Well-known Microsoft public client ID (Azure PowerShell)
/// Pre-consented for Dynamics 365 / Dataverse access
let [<Literal>] WellKnownPublicClientId = "51f81489-12ee-4a9e-aaae-a2591f45987d"

let ensureClientIsReady (client: ServiceClient) =
  match client.IsReady with
  | false ->
    let s = sprintf "Client could not authenticate. If the application user was just created, it might take a while before it is available.\n%s" client.LastError
    in failwith s
  | true -> client

/// Connect using OAuth (interactive browser login)
let internal getCrmServiceClient userName password (orgUrl: Uri) mfaAppId mfaReturnUrl (prompt: PromptBehavior) =
  let promptStr =
    match prompt with
    | PromptBehavior.Always -> "Always"
    | PromptBehavior.Never -> "Never"
    | PromptBehavior.RefreshSession -> "RefreshSession"
    | PromptBehavior.SelectAccount -> "SelectAccount"
    | _ -> "Auto"
  let connStr =
    sprintf "AuthType=OAuth;Url=%s;UserName=%s;Password=%s;AppId=%s;RedirectUri=%s;LoginPrompt=%s;TokenCacheStorePath=%s"
      (orgUrl.ToString()) userName password mfaAppId mfaReturnUrl promptStr
      (Path.Combine(Path.GetTempPath(), "xrmcontext-tokencache.bin"))
  new ServiceClient(connStr)
  |> ensureClientIsReady
  |> fun x -> x :> IOrganizationService

/// Connect using Client Secret
let internal getCrmServiceClientClientSecret (org: Uri) appId clientSecret =
  let connStr =
    sprintf "AuthType=ClientSecret;Url=%s;ClientId=%s;ClientSecret=%s"
      (org.ToString()) appId clientSecret
  new ServiceClient(connStr)
  |> ensureClientIsReady
  |> fun x -> x :> IOrganizationService

/// Connect using a full connection string
let internal getCrmServiceClientConnectionString (connectionString: string option) =
  if connectionString.IsNone then failwith "Ensure connectionString is set when using ConnectionString method" else
  new ServiceClient(connectionString.Value)
  |> ensureClientIsReady
  |> fun x -> x :> IOrganizationService

/// Connect using username/password (AD or Federation) via connection string
let internal getProxyConnection (orgUrl: Uri) username password domain =
  let connStr =
    if String.IsNullOrWhiteSpace(domain) then
      sprintf "AuthType=Office365;Url=%s;UserName=%s;Password=%s"
        (orgUrl.ToString()) username password
    else
      sprintf "AuthType=AD;Url=%s;UserName=%s;Password=%s;Domain=%s"
        (orgUrl.ToString()) username password domain
  new ServiceClient(connStr)
  |> ensureClientIsReady
  |> fun x -> x :> IOrganizationService

/// Get the base Dataverse URL from a full OData/SOAP endpoint URL
let internal getBaseUrl (orgUrl: Uri) =
  let urlStr = orgUrl.ToString()
  match urlStr.IndexOf("/XRMServices") with
  | -1 ->
    match urlStr.IndexOf("/api/") with
    | -1 -> urlStr.TrimEnd('/')
    | idx -> urlStr.Substring(0, idx).TrimEnd('/')
  | idx -> urlStr.Substring(0, idx).TrimEnd('/')

/// Build an MSAL PublicClientApplication with persistent file-based token cache
let internal buildMsalApp (clientId: string) (authority: string) =
  let app =
    PublicClientApplicationBuilder
      .Create(clientId)
      .WithAuthority(authority)
      .WithDefaultRedirectUri()
      .Build()

  // Set up persistent token cache in ~/.xrmcontext/
  let cacheDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".xrmcontext")
  Directory.CreateDirectory(cacheDir) |> ignore
  let cacheFile = Path.Combine(cacheDir, "msal-token-cache.bin")

  let storageProperties =
    StorageCreationPropertiesBuilder(Path.GetFileName(cacheFile), Path.GetDirectoryName(cacheFile))
      .WithUnprotectedFile()
      .Build()

  let cacheHelper =
    MsalCacheHelper.CreateAsync(storageProperties)
    |> Async.AwaitTask
    |> Async.RunSynchronously

  cacheHelper.RegisterCache(app.UserTokenCache)
  app

/// Connect using Device Code flow (headless/CLI environments)
let internal getCrmServiceClientDeviceCode (orgUrl: Uri) (appId: string) (tenantId: string) =
  let baseUrl = getBaseUrl orgUrl
  let scope = sprintf "%s/.default" baseUrl

  let authority =
    if String.IsNullOrWhiteSpace(tenantId) then
      "https://login.microsoftonline.com/organizations"
    else
      sprintf "https://login.microsoftonline.com/%s" tenantId

  // Use well-known public client ID (user's app reg may be confidential)
  let effectiveClientId =
    if String.IsNullOrWhiteSpace(appId) then WellKnownPublicClientId
    else appId

  let app = buildMsalApp effectiveClientId authority

  // Try silent token acquisition from cache first
  let tokenResult =
    let accounts = app.GetAccountsAsync() |> Async.AwaitTask |> Async.RunSynchronously
    let cachedAccount = accounts |> Seq.tryHead
    match cachedAccount with
    | Some account ->
      try
        eprintfn "Found cached credentials, attempting silent authentication..."
        app.AcquireTokenSilent([| scope |], account)
          .ExecuteAsync()
        |> Async.AwaitTask
        |> Async.RunSynchronously
      with
      | _ ->
        eprintfn "Cached token expired, requesting new device code..."
        app.AcquireTokenWithDeviceCode(
          [| scope |],
          fun dcr ->
            eprintfn "%s" dcr.Message
            Task.CompletedTask
        ).ExecuteAsync()
        |> Async.AwaitTask
        |> Async.RunSynchronously
    | None ->
      eprintfn ""
      eprintfn "=== Device Code Authentication ==="
      eprintfn "You will be prompted with a code to enter at https://microsoft.com/devicelogin"
      eprintfn ""
      app.AcquireTokenWithDeviceCode(
        [| scope |],
        fun dcr ->
          eprintfn "%s" dcr.Message
          Task.CompletedTask
      ).ExecuteAsync()
      |> Async.AwaitTask
      |> Async.RunSynchronously

  eprintfn "Authenticated as: %s" tokenResult.Account.Username

  // Create ServiceClient with token provider (uses cache for refresh)
  let instanceUri = Uri(baseUrl)
  let tokenProvider =
    Func<string, Task<string>>(fun _ ->
      task {
        try
          let! result =
            app.AcquireTokenSilent([| scope |], tokenResult.Account)
              .ExecuteAsync()
          return result.AccessToken
        with
        | _ ->
          let! result =
            app.AcquireTokenWithDeviceCode(
              [| scope |],
              fun dcr ->
                eprintfn "%s" dcr.Message
                Task.CompletedTask
            ).ExecuteAsync()
          return result.AccessToken
      })

  new ServiceClient(instanceUri, tokenProvider, true, null)
  |> ensureClientIsReady
  |> fun x -> x :> IOrganizationService
