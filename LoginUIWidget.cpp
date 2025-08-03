// Fill out your copyright notice in the Description page of Project Settings.


#include "LoginUIWidget.h"
#include "Components/Button.h"
#include "Components/TextBlock.h"
#include "HAL/PlatformProcess.h"
#include "GenericPlatform/GenericPlatformHttp.h"
#include "GenericPlatform/GenericPlatformMisc.h"
#include "HttpModule.h"

#include "Async/Async.h"
#include "Sockets.h"
#include "SocketSubsystem.h"
#include "Networking.h"
#include "IPAddress.h"

#include "Interfaces/IHttpRequest.h"
#include "Interfaces/IHttpResponse.h"
#include "Dom/JsonObject.h"
#include "Serialization/JsonReader.h"
#include "Serialization/JsonSerializer.h"


void ULoginUIWidget::NativeConstruct()
{
    Super::NativeConstruct();

    if (SigninButton)
        SigninButton->OnClicked.AddDynamic(this, &ULoginUIWidget::OnSigninClicked);

    if (SignoutButton)
        SignoutButton->OnClicked.AddDynamic(this, &ULoginUIWidget::OnSignoutClicked);

    // Set the OIDC values you got from the Descope app
    ClientId = TEXT("replace-with-cliend-id-from-descope");
    RedirectUri = TEXT("http://localhost:3000/callback");
    RedirectLogoutUri = TEXT("http://localhost:3000/logout-callback");

    // various URLs 
    AuthUrl = TEXT("https://api.descope.com/oauth2/v1/authorize");
    TokenUrl = TEXT("https://api.descope.com/oauth2/v1/token");
    LogoutUrl = TEXT("https://api.descope.com/oauth2/v1/logout");
	UserInfoUrl = TEXT("https://api.descope.com/oauth2/v1/userinfo");

    // logged in status and a token variable that is empty by default
    bIsLoggedIn = false;
    IdToken = TEXT("");

    UpdateUI();
}

void ULoginUIWidget::OnSigninClicked()
{
    StartOAuthLogin();
}

void ULoginUIWidget::OnSignoutClicked()
{
    UE_LOG(LogTemp, Log, TEXT("Signout button clicked"));
    PerformSignout();
}

// sets/updates the current login state and updates the UI
void ULoginUIWidget::SetLoginState(bool bNewLoginState)
{
	bIsLoggedIn = bNewLoginState;
	UpdateUI();
}

// Refreshes the UI based on the current login state
void ULoginUIWidget::UpdateUI()
{
	// Update the status text to reflect login state
	if (TextResult)
	{
		TextResult->SetText(FText::FromString(bIsLoggedIn ? TEXT("Logged in") : TEXT("Not logged in")));
	}

	// Show or hide the login button based on state
	if (SigninButton)
	{
		SigninButton->SetVisibility(bIsLoggedIn ? ESlateVisibility::Collapsed : ESlateVisibility::Visible);
	}

	// Show or hide the logout button based on state
	if (SignoutButton)
	{
		SignoutButton->SetVisibility(bIsLoggedIn ? ESlateVisibility::Visible : ESlateVisibility::Collapsed);
	}
}

void ULoginUIWidget::ListenForAuthCodeInBackground()
{
    // Start a background thread using a lambda
    TFunction<void()> Task = [this]()
        {
            FSocket* ListenerSocket = nullptr;
            FSocket* ConnectionSocket = nullptr;

            try
            {
                // Create a new socket to listen for incoming connections
                ListenerSocket = ISocketSubsystem::Get(PLATFORM_SOCKETSUBSYSTEM)->CreateSocket(NAME_Stream, TEXT("AuthSocket"), false);
                if (!ListenerSocket)
                {
                    UE_LOG(LogTemp, Error, TEXT("Failed to create listener socket"));
                    return;
                }

                // Setup the IP address and port
                TSharedRef<FInternetAddr> Addr = ISocketSubsystem::Get(PLATFORM_SOCKETSUBSYSTEM)->CreateInternetAddr();
                bool bIsValid;
                Addr->SetIp(TEXT("127.0.0.1"), bIsValid);
                Addr->SetPort(3000);

                if (!bIsValid)
                {
                    UE_LOG(LogTemp, Error, TEXT("Invalid IP address"));
                    return;
                }

                // Set socket to reuse address (prevents "address already in use" errors)
                ListenerSocket->SetReuseAddr(true);
                ListenerSocket->SetNonBlocking(false);

                // Bind and listen on the port
                if (!ListenerSocket->Bind(*Addr))
                {
                    UE_LOG(LogTemp, Error, TEXT("Failed to bind to port 3000"));
                    return;
                }

                if (!ListenerSocket->Listen(1))
                {
                    UE_LOG(LogTemp, Error, TEXT("Failed to listen on port 3000"));
                    return;
                }

                UE_LOG(LogTemp, Log, TEXT("Listening for Descope redirect on http://localhost:3000/callback"));

                // Wait for an incoming connection with timeout
                bool bHasPendingConnection = false;
                int32 TimeoutCounter = 0;
                const int32 MaxTimeout = 3000; // 300 seconds (100ms * 3000)

                while (!bHasPendingConnection && TimeoutCounter < MaxTimeout)
                {
                    if (ListenerSocket->HasPendingConnection(bHasPendingConnection))
                    {
                        if (bHasPendingConnection)
                        {
                            ConnectionSocket = ListenerSocket->Accept(TEXT("IncomingAuthConnection"));
                            break;
                        }
                    }

                    FPlatformProcess::Sleep(0.1f); // Sleep 100ms
                    TimeoutCounter++;
                }

                if (!ConnectionSocket)
                {
                    UE_LOG(LogTemp, Warning, TEXT("No connection received within timeout"));
                    return;
                }

                UE_LOG(LogTemp, Log, TEXT("OAuth callback connection established"));

                // Read the HTTP request with proper buffering
                FString RequestString;
                bool bDataReceived = false;

                // Give some time for data to arrive
                FPlatformProcess::Sleep(0.1f);

                // Read data in chunks
                TArray<uint8> Buffer;
                Buffer.SetNumZeroed(4096); // 4KB buffer

                uint32 PendingDataSize = 0;
                int32 TotalBytesRead = 0;

                // Check for pending data multiple times
                for (int32 ReadAttempts = 0; ReadAttempts < 10; ReadAttempts++)
                {
                    if (ConnectionSocket->HasPendingData(PendingDataSize) && PendingDataSize > 0)
                    {
                        int32 BytesRead = 0;
                        if (ConnectionSocket->Recv(Buffer.GetData(), FMath::Min(PendingDataSize, (uint32)Buffer.Num() - 1), BytesRead))
                        {
                            if (BytesRead > 0)
                            {
                                // Null terminate the buffer
                                Buffer[BytesRead] = 0;
                                RequestString += FString(ANSI_TO_TCHAR(reinterpret_cast<const char*>(Buffer.GetData())));
                                TotalBytesRead += BytesRead;
                                bDataReceived = true;

                                // Check if we've received the complete HTTP request (ends with \r\n\r\n)
                                if (RequestString.Contains(TEXT("\r\n\r\n")))
                                {
                                    break;
                                }
                            }
                        }
                    }

                    // Small delay between read attempts
                    FPlatformProcess::Sleep(0.05f);
                }

                if (!bDataReceived || RequestString.IsEmpty())
                {
                    UE_LOG(LogTemp, Error, TEXT("No HTTP data received from connection"));
                    return;
                }

                UE_LOG(LogTemp, Log, TEXT("Received HTTP Request: %s"), *RequestString.Left(200)); // Log first 200 chars

                // Extract code and state from URL 
                FString Code;
                FString State;

                // Look for the GET line
                FString GetLine;
                if (RequestString.Split(TEXT("\r\n"), &GetLine, nullptr))
                {
                    // Parse the query string
                    if (GetLine.Contains(TEXT("GET /callback")))
                    {
                        FString QueryPart;
                        if (GetLine.Split(TEXT("?"), nullptr, &QueryPart))
                        {
                            // Remove HTTP version part
                            FString HttpVersionPart;
                            if (QueryPart.Split(TEXT(" "), &QueryPart, &HttpVersionPart))
                            {
                                // QueryPart now contains just the query string
                            }
                            else
                            {
                                // No space found, use the whole string
                            }

                            // Parse query parameters
                            TArray<FString> Params;
                            QueryPart.ParseIntoArray(Params, TEXT("&"));

                            for (const FString& Param : Params)
                            {
                                FString Key, Value;
                                if (Param.Split(TEXT("="), &Key, &Value))
                                {
                                    if (Key == TEXT("code"))
                                    {
                                        Code = FGenericPlatformHttp::UrlDecode(Value);
                                    }
                                    else if (Key == TEXT("state"))
                                    {
                                        State = FGenericPlatformHttp::UrlDecode(Value);
                                    }
                                }
                            }
                        }
                    }
                }

                if (Code.IsEmpty())
                {
                    UE_LOG(LogTemp, Error, TEXT("Failed to extract auth code from request"));

                    // Send error response
                    FString ErrorResponse = TEXT("HTTP/1.1 400 Bad Request\r\n")
                        TEXT("Content-Type: text/html\r\n")
                        TEXT("Connection: close\r\n\r\n")
                        TEXT("<html><body><h2>Error: No authorization code received</h2></body></html>");

                    auto AnsiError = StringCast<ANSICHAR>(*ErrorResponse);
                    int32 Sent;
                    ConnectionSocket->Send((uint8*)AnsiError.Get(), AnsiError.Length(), Sent);
                    return;
                }

                // Store the captured code
                CapturedAuthCode = Code;
                UE_LOG(LogTemp, Log, TEXT("Successfully captured Auth Code: %s"), *Code);

                // Send success response
                FString Response = TEXT("HTTP/1.1 200 OK\r\n")
                    TEXT("Content-Type: text/html; charset=utf-8\r\n")
                    TEXT("Connection: close\r\n")
                    TEXT("Content-Length: 120\r\n\r\n")
                    TEXT("<html><body style='font-family:Arial;text-align:center;padding:50px;'><h2>Login Successful!</h2></body></html>");

                auto Ansi = StringCast<ANSICHAR>(*Response);
                int32 Sent;
                if (!ConnectionSocket->Send((uint8*)Ansi.Get(), Ansi.Length(), Sent))
                {
                    UE_LOG(LogTemp, Warning, TEXT("Failed to send HTTP response"));
                }
                else
                {
                    UE_LOG(LogTemp, Log, TEXT("HTTP response sent successfully"));
                }

                // Small delay to ensure response is sent
                FPlatformProcess::Sleep(0.1f);
            }
            catch (const std::exception& e)
            {
                UE_LOG(LogTemp, Error, TEXT("Exception in OAuth listener: %s"), ANSI_TO_TCHAR(e.what()));
            }
            catch (...)
            {
                UE_LOG(LogTemp, Error, TEXT("Unknown exception in OAuth listener"));
            }

            // Cleanup - ALWAYS close sockets
            if (ConnectionSocket)
            {
                ConnectionSocket->Close();
                ISocketSubsystem::Get(PLATFORM_SOCKETSUBSYSTEM)->DestroySocket(ConnectionSocket);
            }

            if (ListenerSocket)
            {
                ListenerSocket->Close();
                ISocketSubsystem::Get(PLATFORM_SOCKETSUBSYSTEM)->DestroySocket(ListenerSocket);
            }

            // Return to game thread to update UI
            AsyncTask(ENamedThreads::GameThread, [this, Code = CapturedAuthCode]()
                {
                    if (!Code.IsEmpty())
                    {
                        UE_LOG(LogTemp, Log, TEXT("Updating UI and exchanging code for tokens"));
                        SetLoginState(true);
                        ExchangeAuthCodeForTokens(Code);
                    }
                    else
                    {
                        UE_LOG(LogTemp, Error, TEXT("No auth code to process"));
                    }
                });
        };

    ::Async(EAsyncExecution::Thread, Task);
}

// Updated token exchange function using PCKE
void ULoginUIWidget::ExchangeAuthCodeForTokens(const FString& Code)
{
    UE_LOG(LogTemp, Log, TEXT("Starting PKCE token exchange for code: %s"), *Code);

    // Create HTTP request
    TSharedRef<IHttpRequest> Request = FHttpModule::Get().CreateRequest();

    // Use the correct Descope OAuth2 token endpoint
    Request->SetURL(TokenUrl);
    Request->SetVerb(TEXT("POST"));
    Request->SetHeader(TEXT("Content-Type"), TEXT("application/x-www-form-urlencoded"));

    // For PKCE flow, NO Authorization header needed - client_id goes in the body

    UE_LOG(LogTemp, Log, TEXT("Using client_id: %s"), *ClientId);
    UE_LOG(LogTemp, Log, TEXT("Using redirect_uri: %s"), *RedirectUri);
    UE_LOG(LogTemp, Log, TEXT("Using code_verifier: %s"), *CodeVerifier);

    // Format POST body with PKCE parameters
    FString PostData = FString::Printf(
        TEXT("grant_type=authorization_code&")
        TEXT("client_id=%s&")
        TEXT("code=%s&")
        TEXT("redirect_uri=%s&")
        TEXT("code_verifier=%s"),
        *FGenericPlatformHttp::UrlEncode(ClientId),
        *FGenericPlatformHttp::UrlEncode(Code),
        *FGenericPlatformHttp::UrlEncode(RedirectUri),
        *FGenericPlatformHttp::UrlEncode(CodeVerifier)
    );

    UE_LOG(LogTemp, Log, TEXT("POST data: %s"), *PostData);

    Request->SetContentAsString(PostData);

    // Set up response handler (same as before)
    Request->OnProcessRequestComplete().BindLambda([this](FHttpRequestPtr Request, FHttpResponsePtr Response, bool bSuccess)
        {
            UE_LOG(LogTemp, Log, TEXT("Token exchange response received. Success: %s"), bSuccess ? TEXT("true") : TEXT("false"));

            if (!bSuccess || !Response.IsValid())
            {
                UE_LOG(LogTemp, Error, TEXT("Token exchange request failed - network error"));
                return;
            }

            int32 ResponseCode = Response->GetResponseCode();
            FString ResponseString = Response->GetContentAsString();

            UE_LOG(LogTemp, Log, TEXT("HTTP Response Code: %d"), ResponseCode);
            UE_LOG(LogTemp, Log, TEXT("Response Body: %s"), *ResponseString);

            if (ResponseCode != 200)
            {
                UE_LOG(LogTemp, Error, TEXT("Token exchange failed with HTTP %d"), ResponseCode);

                // Parse error response
                TSharedPtr<FJsonObject> ErrorJson;
                TSharedRef<TJsonReader<>> ErrorReader = TJsonReaderFactory<>::Create(ResponseString);
                if (FJsonSerializer::Deserialize(ErrorReader, ErrorJson) && ErrorJson.IsValid())
                {
                    FString ErrorDescription;
                    if (ErrorJson->TryGetStringField(TEXT("errorDescription"), ErrorDescription))
                    {
                        UE_LOG(LogTemp, Error, TEXT("Error description: %s"), *ErrorDescription);
                    }

                    FString ErrorMessage;
                    if (ErrorJson->TryGetStringField(TEXT("errorMessage"), ErrorMessage))
                    {
                        UE_LOG(LogTemp, Error, TEXT("Error message: %s"), *ErrorMessage);
                    }
                }
                return;
            }

            // Parse successful JSON response
            TSharedPtr<FJsonObject> JsonObject;
            TSharedRef<TJsonReader<>> Reader = TJsonReaderFactory<>::Create(ResponseString);

            if (!FJsonSerializer::Deserialize(Reader, JsonObject) || !JsonObject.IsValid())
            {
                UE_LOG(LogTemp, Error, TEXT("Failed to parse token JSON response: %s"), *ResponseString);
                return;
            }

            // Extract tokens
            FString AccessToken;
            FString RetrievedIdToken;
            FString RefreshToken;

            JsonObject->TryGetStringField(TEXT("access_token"), AccessToken);
            JsonObject->TryGetStringField(TEXT("id_token"), RetrievedIdToken);
            JsonObject->TryGetStringField(TEXT("refresh_token"), RefreshToken);

            // Store the ID token
            IdToken = RetrievedIdToken;

            UE_LOG(LogTemp, Log, TEXT("Tokens received successfully!"));
            UE_LOG(LogTemp, Log, TEXT("Access Token: %s"), AccessToken.IsEmpty() ? TEXT("EMPTY") : TEXT("RECEIVED"));
            UE_LOG(LogTemp, Log, TEXT("ID Token: %s"), RetrievedIdToken.IsEmpty() ? TEXT("EMPTY") : TEXT("RECEIVED"));
            UE_LOG(LogTemp, Log, TEXT("Refresh Token: %s"), RefreshToken.IsEmpty() ? TEXT("EMPTY") : TEXT("RECEIVED"));

            if (!AccessToken.IsEmpty())
            {
                SetLoginState(true);
                FetchUserProfile(AccessToken);
            }
            else
            {
                UE_LOG(LogTemp, Error, TEXT("No access token received"));
            }
        });

    UE_LOG(LogTemp, Log, TEXT("Sending PKCE token exchange request to Descope"));
    Request->ProcessRequest();
}

// Fetches the authenticated user's profile info from Descope using the access token
void ULoginUIWidget::FetchUserProfile(const FString& Token)
{
	// Create a new HTTP GET request using Unreal's HTTP module
	TSharedRef<IHttpRequest> Request = FHttpModule::Get().CreateRequest();

	// Set the URL to Descope's /userinfo endpoint
	Request->SetURL(UserInfoUrl);

	// Set HTTP method to GET
	Request->SetVerb(TEXT("GET"));

	// Add the Authorization header using the Bearer token
	Request->SetHeader(TEXT("Authorization"), FString::Printf(TEXT("Bearer %s"), *Token));

	// Set up the callback that will run when the HTTP request completes
	Request->OnProcessRequestComplete().BindLambda([this](FHttpRequestPtr Req, FHttpResponsePtr Resp, bool bSuccess)
		{
			// Check if the request failed or the response is invalid
			if (!bSuccess || !Resp.IsValid())
			{
				UE_LOG(LogTemp, Error, TEXT("Failed to fetch user info."));
				return;
			}

			// Extract the response content as a JSON string
			FString JsonStr = Resp->GetContentAsString();

			// Prepare to deserialize the JSON string into a JSON object
			TSharedPtr<FJsonObject> JsonObject;
			TSharedRef<TJsonReader<>> Reader = TJsonReaderFactory<>::Create(JsonStr);

			// Try to parse the JSON
			if (FJsonSerializer::Deserialize(Reader, JsonObject) && JsonObject.IsValid())
			{
				// Extract the user's email and name from the JSON object
				UserEmail = JsonObject->GetStringField(ANSI_TO_TCHAR("email"));
				UserName = JsonObject->GetStringField(ANSI_TO_TCHAR("name"));

				// Mark the user as logged in
				bIsLoggedIn = true;

				// Log the result to the output log for debugging
				UE_LOG(LogTemp, Log, TEXT("User Info: %s, %s"), *UserName, *UserEmail);

				AsyncTask(ENamedThreads::GameThread, [this]()
					{
						if (TextResult)
						{
							TextResult->SetText(FText::FromString(
								FString::Printf(TEXT("Logged in Username: %s Email: %s"), *UserName, *UserEmail)
							));
						}
					});
			}
			else
			{
				UE_LOG(LogTemp, Error, TEXT("Failed to parse user info JSON."));
			}
		});

	Request->ProcessRequest();
}

void ULoginUIWidget::GeneratePKCEParameters()
{
    // for now, use hardcoded values
    // you should update this method to generate random values with the SHA256 hashing algorithm
    
    CodeVerifier = TEXT("swdfRWQqYYc03fDclJyEH4_jOKnHg9vZoE_D-tvDCgs");
    CodeChallenge = TEXT("Bgf4g3yBqaujLtdxipTVqTziSAIgdkGdk_N7lw3X-E4");
    State = TEXT("Y0CM66RFPChBSu01hC12P4ipjdC37klnK2dgkjy7YJQ");

    UE_LOG(LogTemp, Log, TEXT("Generated PKCE parameters:"));
    UE_LOG(LogTemp, Log, TEXT("Code Verifier (%d chars): %s"), CodeVerifier.Len(), *CodeVerifier);
    UE_LOG(LogTemp, Log, TEXT("Code Challenge (%d chars): %s"), CodeChallenge.Len(), *CodeChallenge);
    UE_LOG(LogTemp, Log, TEXT("State (%d chars): %s"), State.Len(), *State);
}

// Updated function to start OAuth login with proper PKCE
void ULoginUIWidget::StartOAuthLogin()
{
    // Generate PKCE parameters first
    GeneratePKCEParameters();

    // Start the callback listener
    ListenForAuthCodeInBackground();

    // Small delay to ensure listener is ready
    FPlatformProcess::Sleep(1.0f);

    // Build OAuth authorization URL with PKCE parameters
    FString LoginUrl = FString::Printf(
        TEXT("%s?")
        TEXT("client_id=%s&")
        TEXT("response_type=code&")
        TEXT("redirect_uri=%s&")
        TEXT("scope=openid profile email&")
        TEXT("state=%s&")
        TEXT("code_challenge=%s&")
        TEXT("code_challenge_method=S256"),
        *AuthUrl,
        *FGenericPlatformHttp::UrlEncode(ClientId),
        *FGenericPlatformHttp::UrlEncode(RedirectUri),
        *FGenericPlatformHttp::UrlEncode(State),
        *FGenericPlatformHttp::UrlEncode(CodeChallenge)

    );

    UE_LOG(LogTemp, Log, TEXT("Opening OAuth URL: %s"), *LoginUrl);

    // Open browser
    FPlatformProcess::LaunchURL(*LoginUrl, nullptr, nullptr);
}

void ULoginUIWidget::PerformSignout()
{
    UE_LOG(LogTemp, Log, TEXT("Starting signout process"));

    // First revoke tokens server-side (optional but recommended)
    RevokeTokens();

    // Clear all local session data
    ClearSessionData();

    // Update UI state immediately (don't wait for server response)
    SetLoginState(false);

    // Update UI text
    AsyncTask(ENamedThreads::GameThread, [this]()
        {
            if (TextResult)
            {
                TextResult->SetText(FText::FromString(TEXT("Signed out successfully")));
            }
        });

    UE_LOG(LogTemp, Log, TEXT("Signout completed"));
}

void ULoginUIWidget::RevokeTokens()
{
    // Only attempt to revoke if we have tokens
    if (IdToken.IsEmpty())
    {
        UE_LOG(LogTemp, Log, TEXT("No tokens to revoke"));
        return;
    }

    UE_LOG(LogTemp, Log, TEXT("Revoking tokens server-side"));

    // Create HTTP request for token revocation
    TSharedRef<IHttpRequest> Request = FHttpModule::Get().CreateRequest();

    // Descope logout endpoint - you may need to adjust this URL based on your Descope configuration
    Request->SetURL(LogoutUrl);
    Request->SetVerb(TEXT("POST"));
    Request->SetHeader(TEXT("Content-Type"), TEXT("application/x-www-form-urlencoded"));

    // Include the ID token in the request body
    FString PostData = FString::Printf(
        TEXT("id_token_hint=%s&")
        TEXT("client_id=%s"),
        *FGenericPlatformHttp::UrlEncode(IdToken),
        *FGenericPlatformHttp::UrlEncode(ClientId)
    );

    Request->SetContentAsString(PostData);

    // Set up response handler
    Request->OnProcessRequestComplete().BindLambda([this](FHttpRequestPtr Request, FHttpResponsePtr Response, bool bSuccess)
        {
            if (bSuccess && Response.IsValid())
            {
                int32 ResponseCode = Response->GetResponseCode();
                UE_LOG(LogTemp, Log, TEXT("Token revocation response: HTTP %d"), ResponseCode);

                if (ResponseCode == 200 || ResponseCode == 204)
                {
                    UE_LOG(LogTemp, Log, TEXT("Tokens successfully revoked server-side"));
                }
                else
                {
                    UE_LOG(LogTemp, Warning, TEXT("Token revocation failed with HTTP %d: %s"),
                        ResponseCode, *Response->GetContentAsString());
                }
            }
            else
            {
                UE_LOG(LogTemp, Warning, TEXT("Token revocation request failed - network error"));
            }
            // Note: We don't update UI here since we already cleared local state
        });

    Request->ProcessRequest();
}

void ULoginUIWidget::ClearSessionData()
{
    UE_LOG(LogTemp, Log, TEXT("Clearing local session data"));

    // Clear all stored tokens and user data
    IdToken.Empty();
    CapturedAuthCode.Empty();
    CodeVerifier.Empty();
    CodeChallenge.Empty();
    State.Empty();
    UserEmail.Empty();
    UserName.Empty();

    // Update login state
    bIsLoggedIn = false;

    UE_LOG(LogTemp, Log, TEXT("Local session data cleared"));
}