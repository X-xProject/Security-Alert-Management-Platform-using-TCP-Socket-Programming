// client side secure communication

#include<stdio.h>
#include<stdlib.h>
#include<string.h>
#include<unistd.h>
#include<arpa/inet.h>

#define PORT 8080
#define MESSAGE_SIZE 900
#define CLIENT_ID_SIZE 50
#define FINAL_MESSAGE_SIZE 1100


int main()
{
	int sock;

	struct sockaddr_in serverAddr;

	char message[MESSAGE_SIZE];
	char clientID[CLIENT_ID_SIZE];
	char finalMessage[FINAL_MESSAGE_SIZE];

	sock=socket(AF_INET,SOCK_STREAM,0);

	serverAddr.sin_family=AF_INET;
	serverAddr.sin_port=htons(PORT);

	inet_pton(AF_INET,"127.0.0.1",&serverAddr.sin_addr);

	connect(sock,
	        (struct sockaddr*)&serverAddr,
	        sizeof(serverAddr));

	printf("Connected to Security Server\n");

	int choice;

	char username[100];
	char password[100];

	printf("\n1. Register\n");
	printf("2. Login\n");
	printf("Choice : ");
	scanf("%d",&choice);

	getchar();

	printf("Username : ");
	fgets(username,sizeof(username),stdin);
	username[strcspn(username,"\n")]=0;

	printf("Password : ");
	fgets(password,sizeof(password),stdin);
	password[strcspn(password,"\n")]=0;

	char authMessage[300];

	if(choice==1)
	{
		sprintf(authMessage,
		        "REGISTER %s %s",
		        username,
		        password);
	}
	else
	{
		sprintf(authMessage,
		        "LOGIN %s %s",
		        username,
		        password);
	}

	send(sock,
	     authMessage,
	     strlen(authMessage),
	     0);

	char reply[100];

	int n=recv(sock,
	           reply,
	           sizeof(reply)-1,
	           0);

	if(n<=0)
	{
		printf("Server Closed.\n");
		close(sock);
		return 0;
	}

	reply[n]='\0';

	printf("%s\n",reply);

	if(strcmp(reply,"AUTH_SUCCESS")!=0 &&
	        strcmp(reply,"REGISTER_SUCCESS")!=0)
	{
		close(sock);
		return 0;
	}

	printf("Enter Client ID : ");

	fgets(clientID,sizeof(clientID),stdin);

	clientID[strcspn(clientID,"\n")]=0;

	clientID[strcspn(clientID,"\n")]='\0';

	while(1)
	{
		printf("\nEnter Message : ");

		fgets(message,sizeof(message),stdin);

		snprintf(finalMessage, sizeof(finalMessage),
		         "[%s] %s", clientID, message);

		send(sock,
		     finalMessage,
		     strlen(finalMessage),
		     0);
	}

	close(sock);

	return 0;
}
